"""UT Portal login API.

Exposes an HTTP endpoint that takes a username/password, drives a real login on
the portal in a hidden browser (see :mod:`app.portal`) and returns the JWT token
obtained from the portal.

Example::

    curl -X POST http://localhost:8000/login \
         -H 'Content-Type: application/json' \
         -d '{"username":"sv_xxx","password":"xxx"}'

The credentials may also be sent as form fields or query parameters.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qsl
from uuid import uuid4

from fastapi import BackgroundTasks, FastAPI, HTTPException, Query, Request
from pydantic import BaseModel, Field, ValidationError

from .portal import login_and_get_token, mask_username

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s — %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)

logger = logging.getLogger("login.api")

app = FastAPI(
    title="UT Portal Login API",
    version="2.0.0",
    description=(
        "Đăng nhập portal.ut.edu.vn như người dùng thật (mở trình duyệt ẩn, "
        "điền form và bấm Đăng nhập) và trả về JWT token thu được. "
        "Trình duyệt chạy headed trong Xvfb nên hoạt động trên terminal không GUI."
    ),
)


class Credentials(BaseModel):
    username: str = Field(..., min_length=1, max_length=256)
    password: str = Field(..., min_length=1, max_length=256)


# Documented in OpenAPI so Swagger UI also offers a JSON/form body, even though
# the body is parsed by hand to support several content types.
_CREDENTIALS_BODY = {
    "requestBody": {
        "required": True,
        "content": {
            "application/json": {
                "schema": {
                    "type": "object",
                    "required": ["username", "password"],
                    "properties": {
                        "username": {"type": "string"},
                        "password": {"type": "string"},
                    },
                }
            },
            "application/x-www-form-urlencoded": {
                "schema": {
                    "type": "object",
                    "required": ["username", "password"],
                    "properties": {
                        "username": {"type": "string"},
                        "password": {"type": "string"},
                    },
                }
            },
        },
    }
}


# In-memory job storage for the asynchronous endpoint. Jobs are lost when the
# process/container restarts.
JOBS: dict[str, dict[str, Any]] = {}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


async def _credentials_from(request: Request, username: str | None, password: str | None) -> Credentials:
    """Accept credentials as JSON body, form fields or query parameters."""
    payload: dict[str, Any] = {}

    content_type = request.headers.get("content-type", "").lower()
    try:
        if "application/json" in content_type:
            body = await request.json()
            if isinstance(body, dict):
                payload = body
        elif "application/x-www-form-urlencoded" in content_type:
            # Parsed by hand so the endpoint works even without python-multipart.
            fields = parse_qsl((await request.body()).decode("utf-8", "replace"), keep_blank_values=True)
            payload = dict(fields)
        elif "multipart/form-data" in content_type:
            form = await request.form()
            payload = {key: value for key, value in form.items() if isinstance(value, str)}
    except Exception:
        # A malformed body is reported as a validation error below.
        payload = {}

    username = username or payload.get("username")
    password = password or payload.get("password")

    if not username or not password:
        raise HTTPException(
            status_code=422,
            detail=(
                "Thiếu username/password. Gửi JSON body {\"username\":...,\"password\":...}, "
                "form field hoặc query parameter."
            ),
        )

    try:
        return Credentials(username=str(username), password=str(password))
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=exc.errors()) from exc


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.post("/login", summary="Đăng nhập và trả token (đồng bộ)", openapi_extra=_CREDENTIALS_BODY)
async def login(
    request: Request,
    username: str | None = Query(default=None, description="Tên đăng nhập portal"),
    password: str | None = Query(default=None, description="Mật khẩu portal"),
):
    """Run one real-user login and return the token.

    Success (HTTP 200)::

        {"success": true, "status": 200, "token": "eyJ...", "message": "...", "raw": {...}}

    Rejected login / failure (HTTP 200, ``success=false``)::

        {"success": false, "stage": "login_logic", "status": 404,
         "error": "Sai thông tin đăng nhập", "body": null}

    ``stage`` is one of ``login_logic`` | ``login_http`` | ``otp_required`` |
    ``turnstile`` | ``timeout`` | ``browser``.
    """
    creds = await _credentials_from(request, username, password)
    logger.info("[API] POST /login | username=%s", mask_username(creds.username))
    return await login_and_get_token(creds.username, creds.password)


async def _execute_login(job_id: str, username: str, password: str) -> None:
    JOBS[job_id]["status"] = "running"
    JOBS[job_id]["started_at"] = _now()
    logger.info("[JOB:%s] Login job started", job_id)

    try:
        result = await login_and_get_token(username, password)
        JOBS[job_id].update(
            {
                "status": "completed",
                "result": result,
                "completed_at": _now(),
            }
        )
        logger.info(
            "[JOB:%s] Login job completed | success=%s | stage=%s",
            job_id,
            result.get("success") if isinstance(result, dict) else None,
            result.get("stage") if isinstance(result, dict) else None,
        )
    except Exception:
        logger.exception("[JOB:%s] Unhandled login job exception", job_id)
        JOBS[job_id].update(
            {
                "status": "failed",
                "error": "Internal login error; inspect server logs",
                "completed_at": _now(),
            }
        )


@app.post(
    "/login/async",
    status_code=202,
    summary="Đăng nhập bất đồng bộ (trả job_id)",
    openapi_extra=_CREDENTIALS_BODY,
)
async def login_async(
    request: Request,
    background_tasks: BackgroundTasks,
    username: str | None = Query(default=None),
    password: str | None = Query(default=None),
):
    """Queue a login and poll ``GET /login/status/{job_id}`` for the token."""
    creds = await _credentials_from(request, username, password)
    job_id = uuid4().hex

    JOBS[job_id] = {"status": "queued", "created_at": _now()}
    logger.info("[API] POST /login/async | job_id=%s", job_id)
    background_tasks.add_task(_execute_login, job_id, creds.username, creds.password)

    return {
        "success": True,
        "job_id": job_id,
        "status": "queued",
        "status_url": f"/login/status/{job_id}",
    }


@app.get("/login/status/{job_id}", summary="Xem kết quả job đăng nhập")
async def login_status(job_id: str):
    job = JOBS.get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Job not found")
    return {"job_id": job_id, **job}
