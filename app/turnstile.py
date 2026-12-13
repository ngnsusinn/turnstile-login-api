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
                bypass_start = time.monotonic()
                try:
                    bypass_ok = await Solver.expectAndBypass(
                        page,
                        backend="patchright",
                        max_attempts=6,
                    )
                except Exception:
                    logger.exception("[TURNSTILE] Bypass raised an exception")
                    return {
                        "success": False,
                        "stage": "bypass_exception",
                        "error": "Turnstile bypass exception; inspect server logs",
                    }

                logger.info(
                    "[TURNSTILE] Bypass finished | success=%s | elapsed=%.2fs",
                    bypass_ok,
                    time.monotonic() - bypass_start,
                )

                if not bypass_ok:
                    logger.warning("[TURNSTILE] Bypass failed")
                    return {
                        "success": False,
                        "stage": "bypass",
                        "error": "Turnstile bypass failed",
                    }

                # Step 2: wait for and extract the Turnstile response token.
                
                # Step 2: wait for and extract the Turnstile response token.
                logger.info(
                    "[TURNSTILE] Token wait started | url=%s | title=%s",
                    page.url,
                    await page.title(),
                )

                token_wait_start = time.monotonic()

                try:
                    await page.wait_for_function(
                        """() => {
                            const fields = document.querySelectorAll(
                                'input[name="cf-turnstile-response"], ' +
                                'textarea[name="cf-turnstile-response"]'
                            );

                            return Array.from(fields).some(
                                el => typeof el.value === 'string' && el.value.trim().length > 0
                            );
                        }""",
                        timeout=60_000,
                        polling=1000,
                    )

                    turnstile_token = await page.evaluate(
                        """() => {
                            const fields = Array.from(document.querySelectorAll(
                                'input[name="cf-turnstile-response"], ' +
                                'textarea[name="cf-turnstile-response"]'
                            ));

                            const field = fields.find(
                                el => typeof el.value === 'string' && el.value.trim().length > 0
                            );

                            return field ? field.value.trim() : null;
                        }"""
                    )

                except Exception:
                    # Collect DOM diagnostics without exposing the actual token.
                    try:
                        diagnostics = await page.evaluate(
                            """() => {
                                const selector =
                                    'input[name="cf-turnstile-response"], ' +
                                    'textarea[name="cf-turnstile-response"]';

                                const fields = Array.from(document.querySelectorAll(selector));

                                return {
                                    url: location.origin + location.pathname,
                                    title: document.title,
                                    readyState: document.readyState,
                                    inputCount: document.querySelectorAll(
                                        'input[name="cf-turnstile-response"]'
                                    ).length,
                                    textareaCount: document.querySelectorAll(
                                        'textarea[name="cf-turnstile-response"]'
                                    ).length,
                                    valueLengths: fields.map(el => el.value.length),
                                    iframeOrigins: Array.from(document.querySelectorAll('iframe'))
                                        .map(el => {
                                            try {
                                                return new URL(el.src).origin;
                                            } catch {
                                                return 'unknown';
                                            }
                                        })
                                };
                            }"""
                        )
                    except Exception as diagnostic_error:
                        diagnostics = {
                            "diagnostic_error": type(diagnostic_error).__name__
                        }

                    logger.error(
                        "[TURNSTILE] Token diagnostics: %s",
                        diagnostics,
                    )

                    logger.exception(
                        "[TURNSTILE] Failed waiting for token | elapsed=%.2fs",
                        time.monotonic() - token_wait_start,
                    )

                    return {
                        "success": False,
                        "stage": "extract_turnstile_token",
                        "error": "Could not obtain Turnstile token; inspect server logs",
                    }

                if not turnstile_token:
                    logger.error("[TURNSTILE] Token is empty")
                    return {
                        "success": False,
                        "stage": "extract_turnstile_token",
                        "error": "Empty Turnstile token",
                    }

                logger.info(
                    "[TURNSTILE] Token acquired | length=%d | fingerprint=%s | wait=%.2fs",
                    len(turnstile_token),
                    token_fingerprint(turnstile_token),
                    time.monotonic() - token_wait_start,
                )


                # Step 3: submit the login request immediately after token extraction.
                request_data = {"username": username, "password": password}
                logger.info(
                    "[PORTAL] Preparing POST | url=%s | username=%s | fields=%s",
                    LOGIN_URL,
                    mask_username(username),
                    list(request_data.keys()),
                )
                logger.info(
                    "[PORTAL] Sending login POST | turnstile_fingerprint=%s",
                    token_fingerprint(turnstile_token),
                )

                post_start = time.monotonic()
                try:
                    response = await page.request.post(
                        LOGIN_URL,
                        data=request_data,
                        headers={"x-turnstile-token": turnstile_token},
                        timeout=30_000,
                    )
                except Exception:
                    logger.exception(
                        "[PORTAL] POST failed | elapsed=%.2fs",
                        time.monotonic() - post_start,
                    )
                    return {
                        "success": False,
                        "stage": "http_request",
                        "error": "Portal login request failed; inspect server logs",
                    }

                status = response.status
                logger.info(
                    "[PORTAL] Response received | status=%d | elapsed=%.2fs",
                    status,
                    time.monotonic() - post_start,
                )

                try:
                    body = await response.json()
                except Exception:
                    body = (await response.text())[:2000]

                # Log response data with credential/token fields redacted.
                if isinstance(body, (dict, list)):
                    logger.info("[PORTAL] Response data: %s", sanitize_data(body))
                else:
                    logger.info(
                        "[PORTAL] Response body is non-JSON | length=%d | preview=%s",
                        len(body),
                        body[:500],
                    )

                if status != 200:
                    logger.warning("[PORTAL] Login returned non-200 status=%d", status)
                    return {
                        "success": False,
                        "stage": "login_http",
                        "status": status,
                        "body": body,
                    }

                # Step 4: return the JWT to the caller/job store, but never log it.
                if isinstance(body, dict) and body.get("token"):
                    logger.info("[PORTAL] Login response contains token; authentication succeeded")
                    return {
                        "success": True,
                        "status": status,
                        "token": body["token"],
                        "message": body.get("message"),
                        "raw": body,
                    }

                logger.warning("[PORTAL] HTTP 200 but no token found in response")
                return {
                    "success": False,
                    "stage": "login_logic",
                    "status": status,
                    "body": body,
                    "error": "no token in response",
                }

            finally:
                logger.info("[BROWSER] Closing browser context")
                await context.close()

    except Exception:
        logger.exception("[LOGIN] Browser/login flow failed")
        return {
            "success": False,
            "stage": "browser",
            "error": "Browser/login flow failed; inspect server logs",
        }

    finally:
        shutil.rmtree(profile_dir, ignore_errors=True)
        logger.info(
            "[LOGIN] Flow finished | elapsed=%.2fs",
            time.monotonic() - flow_start,
        )


async def login_and_get_token(username: str, password: str) -> dict[str, Any]:
    """Serialize browser sessions and log time spent waiting for the semaphore."""
    logger.info("[JOB] Waiting for login semaphore")
    semaphore_start = time.monotonic()

    async with _SEMAPHORE:
        logger.info(
            "[JOB] Login semaphore acquired | waited=%.2fs",
            time.monotonic() - semaphore_start,
        )
        return await _run_login_flow(username, password)
