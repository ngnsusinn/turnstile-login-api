# UT Portal Turnstile Login API

API wrapper dùng Patchright + Deflare để bypass Cloudflare Turnstile
trên `portal.ut.edu.vn` và trả về JWT token sau khi đăng nhập.

## Endpoint

`POST /login`

**Request**
```json
{ "username": "sv_xxx", "password": "xxx" }
```

**Response thành công (HTTP 200)**
```json
{
  "success": true,
  "status": 200,
  "token": "eyJhbGciOi...",
  "message": "Đăng nhập thành công",
  "raw": { "...": "..." }
}
```

**Response thất bại (HTTP 200, success=false)**
```json
{
  "success": false,
  "stage": "bypass | extract_turnstile_token | login_http | login_logic | browser",
  "error": "mô tả lỗi",
  "status": 401,
  "body": { "...": "..." }
}
```

## Chạy local (Docker)

```bash
docker compose up -d --build
curl -X POST http://localhost:8000/login \
     -H 'Content-Type: application/json' \
     -d '{"username":"...","password":"..."}'
```

## Deploy trên Arcane

1. Đảm bảo image GHCR đã **public**.
2. Trong Arcane → **Containers → Create** → dán image:
   `ghcr.io/<user>/turnstile-login-api:latest`
3. Map port `8000:8000`, đặt `shm_size: 1gb` (nếu Arcane cho phép),
   restart policy `unless-stopped`.
4. Truy cập `http://<host>:8000/docs` để test qua Swagger UI.

## Lưu ý hiệu năng

- Mỗi request spawn 1 Chromium riêng → tốn ~300MB RAM, 5–10s/request.
- `Semaphore(1)` trong code giới hạn 1 request đồng thời.
  Muốn tăng throughput: scale thêm container thay vì tăng concurrency.