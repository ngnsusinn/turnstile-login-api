import logging
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from fastapi import BackgroundTasks, FastAPI, HTTPException
from pydantic import BaseModel, Field

from .turnstile import login_and_get_token

# Ensure application INFO logs are visible in Docker / Arcane logs.
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s — %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)

logger = logging.getLogger("login.api")

app = FastAPI(title="UT Portal Login API", version="1.1.0")


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1)
    password: str = Field(..., min_length=1)


# In-memory job storage. Jobs are lost when the process/container restarts.
JOBS: dict[str, dict[str, Any]] = {}


@app.get("/health")
async def health():
    return {"status": "ok"}


async def execute_login(job_id: str, username: str, password: str) -> None:
    started_at = datetime.now(timezone.utc)
    JOBS[job_id]["status"] = "running"
    JOBS[job_id]["started_at"] = started_at.isoformat()

    logger.info("[JOB:%s] Login job started", job_id)

    try:
        result = await login_and_get_token(username, password)

        JOBS[job_id].update(
            {
                "status": "completed",
                "result": result,
                "completed_at": datetime.now(timezone.utc).isoformat(),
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
                "completed_at": datetime.now(timezone.utc).isoformat(),
            }
        )


@app.post("/login", status_code=202)
async def login(req: LoginRequest, background_tasks: BackgroundTasks):
    job_id = uuid4().hex

    JOBS[job_id] = {
        "status": "queued",
        "created_at": datetime.now(timezone.utc).isoformat(),
    }

    logger.info("[API] Received POST /login | job_id=%s", job_id)
    background_tasks.add_task(
        execute_login,
        job_id,
        req.username,
        req.password,
    )

    logger.info("[API] Login job queued | job_id=%s", job_id)
    return {
        "success": True,
        "job_id": job_id,
        "status": "queued",
        "status_url": f"/login/status/{job_id}",
    }


@app.get("/login/status/{job_id}")
async def login_status(job_id: str):
    job = JOBS.get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Job not found")

    return {"job_id": job_id, **job}
