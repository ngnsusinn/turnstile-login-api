import asyncio
import shutil
import tempfile
from typing import Any

from deflare import Solver
from patchright.async_api import async_playwright

PORTAL_URL = "https://portal.ut.edu.vn"
LOGIN_URL = "https://portal.ut.edu.vn/api/v1/user/login"

# Chỉ cho phép 1 phiên browser chạy đồng thời để tránh OOM & tăng tỷ lệ bypass.
_SEMAPHORE = asyncio.Semaphore(1)


async def _run_login_flow(username: str, password: str) -> dict[str, Any]:
    profile_dir = tempfile.mkdtemp(prefix="pw-profile-")
    try:
        async with async_playwright() as p:
            context = await p.chromium.launch_persistent_context(
                user_data_dir=profile_dir,
                headless=False,  # Bắt buộc False — Xvfb sẽ cung cấp "màn hình"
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
                page = (
                    context.pages[0]
                    if context.pages
                    else await context.new_page()
                )
                await page.goto(
                    PORTAL_URL, wait_until="domcontentloaded", timeout=60_000
                )

                # Bước 1: bypass Turnstile
                try:
                    bypass_ok = await Solver.expectAndBypass(
                        page, backend="patchright", max_attempts=6
                    )
                except Exception as e:
                    return {
                        "success": False,
                        "stage": "bypass_exception",
                        "error": repr(e),
                    }

                if not bypass_ok:
                    return {
                        "success": False,
                        "stage": "bypass",
                        "error": "Turnstile bypass failed",
                    }

                # Bước 2: lấy turnstile token
                try:
                    await page.wait_for_function(
                        """() => {
                            const i = document.querySelector(
                                'input[name="cf-turnstile-response"]'
                            );
                            return i && i.value && i.value.length > 0;
                        }""",
                        timeout=180_000,
                    )
                    turnstile_token = await page.evaluate(
                        """() => {
                            const i = document.querySelector(
                                'input[name="cf-turnstile-response"]'
                            );
                            return i ? i.value : null;
                        }"""
                    )
                except Exception as e:
                    return {
                        "success": False,
                        "stage": "extract_turnstile_token",
                        "error": repr(e),
                    }

                if not turnstile_token:
                    return {
                        "success": False,
                        "stage": "extract_turnstile_token",
                        "error": "empty token",
                    }

                # Bước 3: POST login kèm header x-turnstile-token
                try:
                    response = await page.request.post(
                        LOGIN_URL,
                        data={"username": username, "password": password},
                        headers={"x-turnstile-token": turnstile_token},
                        timeout=30_000,
                    )
                except Exception as e:
                    return {
                        "success": False,
                        "stage": "http_request",
                        "error": repr(e),
                    }

                status = response.status
                try:
                    body = await response.json()
                except Exception:
                    body = (await response.text())[:2000]

                if status != 200:
                    return {
                        "success": False,
                        "stage": "login_http",
                        "status": status,
                        "body": body,
                    }

                # Bước 4: kiểm tra và trả token từ body.token
                if isinstance(body, dict) and body.get("token"):
                    return {
                        "success": True,
                        "status": status,
                        "token": body["token"],
                        "message": body.get("message"),
                        "raw": body,
                    }

                return {
                    "success": False,
                    "stage": "login_logic",
                    "status": status,
                    "body": body,
                    "error": "no token in response",
                }

            finally:
                await context.close()
    except Exception as e:
        return {"success": False, "stage": "browser", "error": repr(e)}
    finally:
        shutil.rmtree(profile_dir, ignore_errors=True)


async def login_and_get_token(username: str, password: str) -> dict[str, Any]:
    """Wrapper có semaphore để giới hạn concurrency."""
    async with _SEMAPHORE:
        return await _run_login_flow(username, password)