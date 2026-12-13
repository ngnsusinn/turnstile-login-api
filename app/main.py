
from fastapi import FastAPI, BackgroundTasks, HTTPException
from pydantic import BaseModel, Field
from uuid import uuid4
from datetime import datetime, timezone
from typing import Any

from .turnstile import login_and_get_token

app = FastAPI(title="UT Portal Login API", version="1.1.0")


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1)
    password: str = Field(..., min_length=1)


# Lưu trạng thái job trong RAM
JOBS: dict[str, dict[str, Any]] = {}


@app.get("/health")
async def health():
    return {"status": "ok"}


async def execute_login(job_id: str, username: str, password: str):
    JOBS[job_id]["status"] = "running"

    try:
        result = await login_and_get_token(username, password)

        JOBS[job_id].update({
            "status": "completed",
            "result": result,
            "completed_at": datetime.now(timezone.utc).isoformat()
        })

    except Exception as e:
        JOBS[job_id].update({
            "status": "failed",
            "error": repr(e),
            "completed_at": datetime.now(timezone.utc).isoformat()
        })


@app.post("/login", status_code=202)
async def login(req: LoginRequest, background_tasks: BackgroundTasks):

    job_id = uuid4().hex

    JOBS[job_id] = {
        "status": "queued",
        "created_at": datetime.now(timezone.utc).isoformat()
    }

    background_tasks.add_task(
        execute_login,
        job_id,
        req.username,
        req.password
    )

    return {
        "success": True,
        "job_id": job_id,
        "status": "queued",
        "status_url": f"/login/status/{job_id}"
    }


@app.get("/login/status/{job_id}")
async def login_status(job_id: str):

    job = JOBS.get(job_id)

    if job is None:
        raise HTTPException(
            status_code=404,
            detail="Job not found"
        )

    return {
        "job_id": job_id,
        **job
    }
