"""Log into the UT portal like a real user and return the JWT token.

The portal (``https://portal.ut.edu.vn``) is a React SPA protected by Cloudflare
Turnstile. A real visitor opens the page, types a username/password and presses
"Đăng nhập"; the SPA obtains a Turnstile token on its own and POSTs the
credentials to ``/api/v1/user/login``. The response body contains the session
JWT (``token``), which the SPA stores as ``localStorage.account``.

This module reproduces exactly that: it opens the page in a (hidden) headed
Chromium, fills the form and clicks the button. It does **not** replay any API
call itself - the portal rejects scripted requests with
``403 {"message": "Không được phép truy cập"}``, and a genuinely headless browser
never receives a Turnstile token, so the UI flow has to be driven for real.

The browser is headed because Turnstile refuses to complete in headless mode;
:mod:`app.display` hides it behind a virtual X display so no GUI is required.

Practical observations baked into this module:

* Headless Chromium never completes Turnstile -> always headed (Xvfb hides it).
* Browsers whose timezone differs from the visitor's IP location get stuck in
  the challenge -> ``timezone_id`` is forced to ``PORTAL_TIMEZONE``.
* Some Cloudflare challenge-platform subdomains are published IPv6-only while
  the machine has no IPv6 -> those names are mapped to a reachable IPv4 anycast
  address in Chromium (``--host-resolver-rules``).
* Weak/loaded machines (small ARM boards) need longer than the SPA's internal
  30s wait to solve the challenge -> when the SPA reports a verification
  failure, the submit button is clicked again until Cloudflare hands the token
  over (the SPA then submits immediately from its cache).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import random
import shutil
import socket
import tempfile
import time
from typing import Any

from patchright.async_api import async_playwright

from .display import DisplayInfo, ensure_display

try:  # Patchright does not re-export its exception classes from ``async_api``.
    from patchright._impl._errors import TargetClosedError
except Exception:  # pragma: no cover - defensive fallback
    TargetClosedError = RuntimeError  # type: ignore[assignment,misc]

logger = logging.getLogger("login.portal")

PORTAL_URL = os.getenv("PORTAL_URL", "https://portal.ut.edu.vn").rstrip("/")
LOGIN_PATH = "/api/v1/user/login"

#: Cloudflare Turnstile refuses to complete when the browser timezone does not
#: match the visitor's IP location (e.g. a UTC container logging into a VN
#: portal). Emulate the portal's local timezone; the value is only used as an
#: emulation override, so no tzdata package is required in the container.
PORTAL_TIMEZONE = os.getenv("PORTAL_TIMEZONE", "Asia/Ho_Chi_Minh")

NAV_TIMEOUT_MS = int(os.getenv("NAV_TIMEOUT_MS", "60000"))
FORM_TIMEOUT_MS = int(os.getenv("FORM_TIMEOUT_MS", "60000"))

#: How long to keep trying the verification step (slow machines can need
#: minutes) and how often to press "Đăng nhập" again while it is pending.
TURNSTILE_TIMEOUT_SECONDS = float(os.getenv("TURNSTILE_TIMEOUT_SECONDS", "300"))
TURNSTILE_RETRY_SECONDS = float(os.getenv("TURNSTILE_RETRY_SECONDS", "12"))

#: Extra full login attempts (fresh browser) when verification still failed.
LOGIN_ATTEMPTS = max(1, int(os.getenv("LOGIN_ATTEMPTS", "1")))

DEBUG_SCREENSHOTS_DIR = os.getenv("DEBUG_SCREENSHOTS_DIR", "").strip()

USERNAME_INPUT = 'input[name="username"]'
PASSWORD_INPUT = 'input[name="password"]'
SUBMIT_BUTTON = 'button[type="submit"]'
ALERT_SELECTOR = '[role="alert"], .MuiAlert-message, .Toastify__toast-body'

#: Cloudflare's widget writes the issued token into this hidden input inside the
#: SPA's widget container. Reading the DOM is essential here: Playwright's
#: ``page.evaluate`` runs in an isolated JS world, so page globals such as
#: ``window.turnstile`` and injected init-script variables are *not* visible,
#: while the DOM is shared with the SPA.
TOKEN_INPUT_SELECTOR = 'input[name="cf-turnstile-response"]'

#: Cloudflare publishes some of its Turnstile challenge-platform subdomains
#: (e.g. ``brunhild.challenges.cloudflare.com``) as IPv6-only. The widget picks
#: one at random, so IPv4-only machines regularly fail to load it and Turnstile
#: never initialises. All those names are served by the same anycast addresses,
#: hence every ``*.challenges.cloudflare.com`` name is mapped onto a resolvable
#: address in Chromium. The list is resolved at runtime; only these fallbacks
#: are hardcoded for the case where DNS is unavailable.
CHALLENGE_PLATFORM_HOSTS = ("challenges.cloudflare.com", "hagen.challenges.cloudflare.com")
CHALLENGE_PLATFORM_FALLBACK_IPS = ("104.18.94.41", "104.18.95.41")

#: Statuses the portal returns when it wants a second factor instead of a JWT.
OTP_REQUIRED_STATUSES = {2002, 2003, 2004}

#: Turnstile failures shown by the SPA as a toast.
TURNSTILE_MARKERS = ("xác minh bảo mật", "xác minh", "turnstile")

#: Allow only one browser flow at a time (each flow is a full Chromium).
_SEMAPHORE = asyncio.Semaphore(1)


class TurnstileBlocked(RuntimeError):
    """The SPA could not complete its Cloudflare Turnstile step."""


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


def _challenge_platform_ip() -> str:
    """IPv4 anycast address that serves Cloudflare's challenge platform."""
    for name in CHALLENGE_PLATFORM_HOSTS:
        try:
            infos = socket.getaddrinfo(name, 443, socket.AF_INET, socket.SOCK_STREAM)
        except OSError:
            continue
        for info in infos:
            address = str(info[4][0])
            if address:
                return address
    return CHALLENGE_PLATFORM_FALLBACK_IPS[0]


def _host_resolver_rules() -> str:
    """Force every Cloudflare challenge subdomain onto a reachable IPv4 host."""
    return f"MAP *.challenges.cloudflare.com {_challenge_platform_ip()}"


async def _launch_context(playwright, display: DisplayInfo):
    """Launch a headed Chromium (hidden behind the virtual display)."""
    profile_dir = tempfile.mkdtemp(prefix="ut-login-profile-")
    resolver_rules = await asyncio.to_thread(_host_resolver_rules)
    logger.info(
        "[BROWSER] Launching Chromium | headless=%s | profile=%s | resolver=%s",
        display.headless,
        profile_dir,
        resolver_rules,
    )
    try:
        context = await playwright.chromium.launch_persistent_context(
            user_data_dir=profile_dir,
            headless=display.headless,
            no_viewport=True,
            timezone_id=PORTAL_TIMEZONE,
            args=[
                "--no-sandbox",
                "--disable-dev-shm-usage",
                # Containers/servers have no GPU: allow Chromium's bundled
                # SwiftShader so WebGL exists (Cloudflare Turnstile needs it).
                "--enable-unsafe-swiftshader",
                f"--host-resolver-rules={resolver_rules}",
                "--window-size=1920,1080",
            ],
        )
    except Exception:
        shutil.rmtree(profile_dir, ignore_errors=True)
        raise
    return context, profile_dir


async def _close_context(context, profile_dir: str | None) -> None:
    if context is not None:
        logger.info("[BROWSER] Closing browser context")
        try:
            await context.close()
        except TargetClosedError:
            logger.info("[BROWSER] Browser context was already closed")
        except Exception:
            logger.warning("[BROWSER] Failed to close browser context", exc_info=True)
    if profile_dir:
        shutil.rmtree(profile_dir, ignore_errors=True)


async def _read_alerts(page) -> list[str]:
    """Return the visible toast/alert texts, like a user would read them."""
    try:
        texts = await page.evaluate(
            """(selector) => Array.from(document.querySelectorAll(selector))
                .map((node) => (node.innerText || '').trim())
                .filter(Boolean)""",
            ALERT_SELECTOR,
        )
    except Exception:
        return []
    return [text for text in (texts or []) if isinstance(text, str) and text]


def _turnstile_blocked(alerts: list[str]) -> bool:
    for alert in alerts:
        lowered = alert.lower()
        if any(marker in lowered for marker in TURNSTILE_MARKERS):
            return True
    return False


async def _click_verification_widget(page) -> bool:
    """Click the Turnstile checkbox if an interactive widget is really visible."""
    try:
        from deflare import Solver
    except Exception:  # pragma: no cover - optional dependency
        return False

    try:
        visible = await page.evaluate(
            """() => Array.from(document.querySelectorAll('iframe')).some((frame) => {
                if (!/challenges\\.cloudflare\\.com/.test(frame.src || '')) return false;
                const box = frame.getBoundingClientRect();
                return box.width > 30 && box.height > 20;
            })"""
        )
        if not visible:
            return False
        logger.info("[TURNSTILE] Interactive verification widget shown; clicking it")
        await Solver.expectAndBypass(page, backend="patchright", max_attempts=4)
        return True
    except Exception:
        logger.warning("[TURNSTILE] Verification click failed", exc_info=True)
        return False


async def _wait_for_form(page) -> bool:
    try:
        await page.wait_for_selector(USERNAME_INPUT, timeout=FORM_TIMEOUT_MS, state="visible")
        return True
    except Exception:
        logger.error("[BROWSER] Login form did not render on %s", PORTAL_URL)
        return False


async def _type_credentials(page, username: str, password: str) -> None:
    """Type the credentials into the form the way a person does."""
    await page.click(USERNAME_INPUT)
    await page.fill(USERNAME_INPUT, "")
    await page.type(USERNAME_INPUT, username, delay=random.randint(15, 45))

    await page.click(PASSWORD_INPUT)
    await page.fill(PASSWORD_INPUT, "")
    await page.type(PASSWORD_INPUT, password, delay=random.randint(15, 45))

    logger.info("[PORTAL] Credentials typed | username=%s", mask_username(username))


async def _token_from_dom(page) -> str | None:
    """Return the Turnstile token Cloudflare stored in the widget container."""
    try:
        token = await page.evaluate(
            """(selector) => {
                for (const input of document.querySelectorAll(selector)) {
                    if (input && typeof input.value === 'string' && input.value) return input.value;
                }
                return null;
            }""",
            TOKEN_INPUT_SELECTOR,
        )
    except Exception:
        return None
    return token if isinstance(token, str) and token else None


async def _wait_for_verification_token(page) -> str | None:
    """Wait until Cloudflare hands a token to the SPA's Turnstile widget.

    Slow machines (small ARM boards, loaded servers) can need minutes while the
    SPA only waits 30s internally. Waiting for the token *before* pressing
    "Đăng nhập" avoids that trap: once it exists the SPA has it cached and
    submits immediately.
    """
    started = time.monotonic()
    deadline = started + TURNSTILE_TIMEOUT_SECONDS
    clicked_widget = False

    logger.info(
        "[TURNSTILE] Waiting for the verification token (up to %ss)",
        int(TURNSTILE_TIMEOUT_SECONDS),
    )
    while time.monotonic() < deadline:
        token = await _token_from_dom(page)
        if token:
            logger.info(
                "[TURNSTILE] Token ready | length=%d | fingerprint=%s | waited=%.2fs",
                len(token),
                token_fingerprint(token),
                time.monotonic() - started,
            )
            return token

        if not clicked_widget:
            clicked_widget = await _click_verification_widget(page)
        await page.wait_for_timeout(1000)

    logger.warning(
        "[TURNSTILE] No token after %ss; submitting anyway",
        int(TURNSTILE_TIMEOUT_SECONDS),
    )
    return None


class _LoginWatcher:
    """Observe the SPA's own login POST (no request is issued by this process)."""

    def __init__(self, page):
        self._future: asyncio.Future = asyncio.get_running_loop().create_future()
        page.on("response", self._on_response)

    def _on_response(self, response) -> None:
        try:
            request = response.request
            if request.method != "POST" or LOGIN_PATH not in response.url:
                return
        except Exception:
            return
        if not self._future.done():
            self._future.set_result(response)

    @property
    def done(self) -> bool:
        return self._future.done()

    async def wait(self, timeout: float):
        return await asyncio.wait_for(asyncio.shield(self._future), timeout)


async def _await_login(page, watcher: _LoginWatcher, submit):
    """Wait for the SPA's login POST, retrying the click while verification pends."""
    deadline = time.monotonic() + TURNSTILE_TIMEOUT_SECONDS
    clicked_widget = False
    last_submit = time.monotonic()

    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise asyncio.TimeoutError

        try:
            return await watcher.wait(min(2.0, remaining))
        except asyncio.TimeoutError:
            if watcher.done:
                continue

        alerts = await _read_alerts(page)
        if _turnstile_blocked(alerts):
            # The SPA gave up on its internal 30s wait. The widget keeps working
            # in the background on slow machines, so press "Đăng nhập" again; by
            # then the SPA has the token cached and submits immediately.
            if time.monotonic() - last_submit >= TURNSTILE_RETRY_SECONDS:
                logger.info(
                    "[TURNSTILE] Verification still pending (%.0fs); clicking submit again",
                    time.monotonic() - last_submit,
                )
                await submit()
                last_submit = time.monotonic()
            continue

        if not clicked_widget:
            clicked_widget = await _click_verification_widget(page)


def _parse_envelope(envelope_status, http_status: int, data: Any) -> dict[str, Any]:
    """Turn the portal's HTTP 200 envelope into our API result."""
    body = data.get("body") if isinstance(data, dict) else None
    message = data.get("message") if isinstance(data, dict) else None
    token = data.get("token") if isinstance(data, dict) else None

    if isinstance(data, dict) and data.get("success") is True and isinstance(token, str) and token:
        return {
            "success": True,
            "status": envelope_status,
            "token": token,
            "message": message or "Đăng nhập thành công",
            "raw": data,
        }

    effective_status = envelope_status if isinstance(envelope_status, int) else http_status

    if effective_status in OTP_REQUIRED_STATUSES:
        return {
            "success": False,
            "stage": "otp_required",
            "status": effective_status,
            "error": message or "Tài khoản yêu cầu xác thực OTP",
            "body": body,
        }

    if http_status != 200:
        return {
            "success": False,
            "stage": "login_http",
            "status": http_status,
            "error": message or f"Portal trả về HTTP {http_status}",
            "body": body,
        }

    return {
        "success": False,
        "stage": "login_logic",
        "status": effective_status,
        "error": message or "Đăng nhập bị từ chối",
        "body": body,
    }


async def _login_like_user(page, username: str, password: str) -> dict[str, Any]:
    """Fill the real form, click "Đăng nhập" and read the resulting JWT."""
    watcher = _LoginWatcher(page)

    async def submit() -> None:
        await page.click(SUBMIT_BUTTON)

    await _type_credentials(page, username, password)
    await _wait_for_verification_token(page)
    logger.info("[PORTAL] Submitting the login form")
    submitted_at = time.monotonic()
    await submit()

    try:
        response = await _await_login(page, watcher, submit)
    except asyncio.TimeoutError:
        alerts = await _read_alerts(page)
        if _turnstile_blocked(alerts):
            logger.error(
                "[TURNSTILE] Verification did not complete within %ss",
                int(TURNSTILE_TIMEOUT_SECONDS),
            )
            await _save_screenshot(page, "turnstile")
            return {
                "success": False,
                "stage": "turnstile",
                "error": "Không thể hoàn tất bước xác minh Cloudflare Turnstile",
            }
        logger.error("[PORTAL] No login response within %ss", int(TURNSTILE_TIMEOUT_SECONDS))
        await _save_screenshot(page, "timeout")
        return {
            "success": False,
            "stage": "timeout",
            "error": f"Portal không phản hồi trong {int(TURNSTILE_TIMEOUT_SECONDS)}s",
        }

    http_status = response.status
    try:
        text = await response.text()
    except Exception:
        text = ""
    try:
        data: Any = json.loads(text) if text else {}
    except Exception:
        data = {"raw_text": text[:2000]}

    envelope_status = data.get("status") if isinstance(data, dict) else None
    logger.info(
        "[PORTAL] Login response received | http=%d | portal_status=%s | elapsed=%.2fs",
        http_status,
        envelope_status,
        time.monotonic() - submitted_at,
    )
    logger.info("[PORTAL] Response data: %s", sanitize_data(data))

    result = _parse_envelope(envelope_status, http_status, data)
    if not result.get("success"):
        await _save_screenshot(page, "login_failed")
        logger.warning(
            "[PORTAL] Login rejected | stage=%s | status=%s | reason=%s",
            result.get("stage"),
            result.get("status"),
            result.get("error"),
        )
        return result

    # Belt and braces: the SPA also stores the JWT in localStorage.
    if not result.get("token"):
        try:
            stored = await page.evaluate("() => localStorage.getItem('account')")
            if isinstance(stored, str) and stored:
                result["token"] = stored
        except Exception:
            pass

    logger.info(
        "[PORTAL] Login succeeded | token_fingerprint=%s",
        token_fingerprint(result["token"]),
    )
    return result


async def _save_screenshot(page, reason: str) -> None:
    if not DEBUG_SCREENSHOTS_DIR:
        return
    try:
        os.makedirs(DEBUG_SCREENSHOTS_DIR, exist_ok=True)
        path = os.path.join(DEBUG_SCREENSHOTS_DIR, f"{reason}-{int(time.time())}.png")
        await page.screenshot(path=path)
        logger.info("[DEBUG] Screenshot saved: %s", path)
    except Exception:
        logger.warning("[DEBUG] Screenshot failed", exc_info=True)


async def _run_login_flow(username: str, password: str) -> dict[str, Any]:
    start = time.monotonic()
    context = None
    profile_dir: str | None = None

    display = await asyncio.to_thread(ensure_display)
    logger.info(
        "[LOGIN] Starting flow | username=%s | portal=%s | %s",
        mask_username(username),
        PORTAL_URL,
        display.describe(),
    )

    try:
        async with async_playwright() as playwright:
            context, profile_dir = await _launch_context(playwright, display)
            try:
                page = context.pages[0] if context.pages else await context.new_page()

                logger.info("[BROWSER] Opening portal: %s", PORTAL_URL)
                navigation_start = time.monotonic()
                await page.goto(PORTAL_URL, wait_until="domcontentloaded", timeout=NAV_TIMEOUT_MS)
                logger.info(
                    "[BROWSER] Portal loaded | elapsed=%.2fs",
                    time.monotonic() - navigation_start,
                )

                if not await _wait_for_form(page):
                    await _save_screenshot(page, "form_missing")
                    return {
                        "success": False,
                        "stage": "browser",
                        "error": "Không tìm thấy form đăng nhập trên portal",
                    }

                await _click_verification_widget(page)
                return await _login_like_user(page, username, password)
            finally:
                # Close the browser while Playwright is still running: returning
                # from the ``async with`` body would close it beforehand.
                await _close_context(context, profile_dir)
                context, profile_dir = None, None

    except Exception as exc:
        logger.exception("[LOGIN] Browser/login flow failed")
        return {
            "success": False,
            "stage": "browser",
            "error": f"Không mở được trình duyệt: {type(exc).__name__}. "
            "Kiểm tra `patchright install chromium` và Xvfb trên máy chủ.",
        }
    finally:
        if context is not None or profile_dir is not None:
            await _close_context(context, profile_dir)
        logger.info("[LOGIN] Flow finished | elapsed=%.2fs", time.monotonic() - start)


async def login_and_get_token(username: str, password: str) -> dict[str, Any]:
    """Serialize browser sessions and log time spent waiting for the semaphore."""
    logger.info("[JOB] Waiting for login semaphore")
    waiting_since = time.monotonic()

    async with _SEMAPHORE:
        logger.info(
            "[JOB] Login semaphore acquired | waited=%.2fs",
            time.monotonic() - waiting_since,
        )
        result: dict[str, Any] = {}
        for attempt in range(1, LOGIN_ATTEMPTS + 1):
            result = await _run_login_flow(username, password)
            if result.get("success") or result.get("stage") != "turnstile":
                break
            if attempt < LOGIN_ATTEMPTS:
                logger.warning(
                    "[TURNSTILE] Attempt %d/%d failed; retrying with a fresh browser session",
                    attempt,
                    LOGIN_ATTEMPTS,
                )
                await asyncio.sleep(2.0)
        return result
