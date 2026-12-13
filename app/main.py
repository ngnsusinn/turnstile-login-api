from fastapi import FastAPI
from pydantic import BaseModel, Field

from .turnstile import login_and_get_token

app = FastAPI(title="UT Portal Login API", version="1.0.0")


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1)
    password: str = Field(..., min_length=1)


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.post("/login")
async def login(req: LoginRequest):
    """
    Trả về:
      - 200 {"success": true, "token": "..."} nếu đăng nhập thành công
      - 200 {"success": false, "stage": "...", "error": "..."} nếu thất bại
    """
    return await login_and_get_token(req.username, req.password)