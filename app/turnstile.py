import asyncio
import hashlib
import logging
import shutil
import tempfile
import time
from typing import Any

from deflare import Solver
from patchright.async_api import async_playwright

logger = logging.getLogger("login.turnstile")

PORTAL_URL = "https://portal.ut.edu.vn"
LOGIN_URL = "https://portal.ut.edu.vn/api/v1/user/login"

# Allow only one browser login flow at a time.
_SEMAPHORE = asyncio.Semaphore(1)


def mask_username(username: str) -> str:
    if len(username) <= 4:
        return "*" * len(username)
    return username[:2] + "*" * (len(username) - 4) + username[-2:]


def token_fingerprint(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:12]


def sanitize_data(data: Any) -> Any:
    """Redact credentials/tokens before writing response data to logs."""
    sensitive_keys = {
        "password",
        "token",
        "access_token",
        "refresh_token",
        "authorization",
        "cf-turnstile-response",
        "x-turnstile-token",
    }

    if isinstance(data, dict):
        sanitized = {}
        for key, value in data.items():
            if str(key).lower() in sensitive_keys:
                sanitized[key] = "[REDACTED]"
            else:
                sanitized[key] = sanitize_data(value)
        return sanitized

    if isinstance(data, list):
        return [sanitize_data(item) for item in data]

    return data


async def _run_login_flow(username: str, password: str) -> dict[str, Any]:
    profile_dir = tempfile.mkdtemp(prefix="pw-profile-")
    flow_start = time.monotonic()

    logger.info("[LOGIN] Starting flow | username=%s", mask_username(username))

    try:
        async with async_playwright() as p:
            logger.info("[BROWSER] Launching Chromium")
            context = await p.chromium.launch_persistent_context(
                user_data_dir=profile_dir,
                headless=False,  # Xvfb supplies the virtual display.
                no_viewport=True,
                args=[
                    "--no-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-blink-features=AutomationControlled",
                    "--disable-gpu",
                    "--window-size=1920,1080",
                ],
            )

            try:
                page = context.pages[0] if context.pages else await context.new_page()

                logger.info("[BROWSER] Opening portal: %s", PORTAL_URL)
                navigation_start = time.monotonic()
                await page.goto(
                    PORTAL_URL,
                    wait_until="domcontentloaded",
                    timeout=60_000,
                )
                logger.info(
                    "[BROWSER] Portal loaded | elapsed=%.2fs",
                    time.monotonic() - navigation_start,
                )

                # Step 1: handle Turnstile.
                logger.info("[TURNSTILE] Starting challenge handling")