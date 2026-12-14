# UT Portal Login API

API nhận `username`/`password`, **tự động mở trình duyệt**, đăng nhập
`portal.ut.edu.vn` **như một người dùng thật** (gõ vào form, bấm "Đăng nhập",
để SPA tự xử lý Cloudflare Turnstile) rồi trả về **JWT token** có được.

Trình duyệt chạy ở chế độ *headed* nhưng bị ẩn sau một **màn hình ảo Xvfb**,
nên API hoạt động bình thường trên **terminal/máy chủ không có GUI**.

```
POST /login  ──►  mở Chromium ẩn  ──►  portal.ut.edu.vn  ──►  gõ user/pass
                                                           ──►  bấm Đăng nhập
                                                           ──►  đọc response
                                                           ──►  trả JWT token
```

## Vì sao phải "chạy như người dùng thật"?

- Portal chặn request không đến từ trình duyệt: gọi thẳng
  `POST /api/v1/user/login` bằng HTTP client sẽ nhận
  `403 {"message": "Không được phép truy cập"}`.
- Trang bắt buộc vượt Cloudflare Turnstile trước khi gửi form. Turnstile
  **không bao giờ hoàn tất trong trình duyệt headless**, nên không thể dùng
  `headless=True`; vì vậy app chạy Chromium headed trên Xvfb (không hiện cửa sổ).
- Vì thế code chỉ điều khiển UI (fill form + click) và *quan sát* response mà
  chính SPA tạo ra — không tự gọi API đăng nhập, không replay request.

## Endpoint

### `POST /login` — đăng nhập đồng bộ, trả token

Tham số (chọn 1 trong 3 cách):

```bash
# JSON body
curl -X POST http://localhost:8000/login \
     -H 'Content-Type: application/json' \
     -d '{"username":"sv_xxx","password":"xxx"}'

# form-urlencoded
curl -X POST http://localhost:8000/login -d 'username=sv_xxx&password=xxx'

# query params
curl -X POST 'http://localhost:8000/login?username=sv_xxx&password=xxx'
```

**Thành công (HTTP 200)**

```json
{
  "success": true,
  "status": 200,
  "token": "eyJhbGciOi...",
  "message": "Đăng nhập thành công",
  "raw": { "success": true, "status": 200, "token": "eyJhbGciOi...", "...": "..." }
}
```

**Thất bại (HTTP 200, `success: false`)**

```json
{
  "success": false,
  "stage": "login_logic",
  "status": 404,
  "error": "Sai thông tin đăng nhập",
  "body": null
}
```

`stage` cho biết lỗi nằm ở đâu:

| stage          | Ý nghĩa                                                          |
| -------------- | ---------------------------------------------------------------- |
| `login_logic`  | Portal từ chối thông tin đăng nhập (sai user/pass, ...)           |
| `login_http`   | Portal trả HTTP khác 200                                          |
| `otp_required` | Tài khoản yêu cầu OTP/2FA (status 2002/2003/2004)                 |
| `turnstile`    | Không vượt được bước xác minh Cloudflare (thường do headless)     |
| `timeout`      | Portal không phản hồi trong `LOGIN_TIMEOUT_SECONDS`               |
| `browser`      | Không mở/điều khiển được trình duyệt (thiếu Chromium/Xvfb, ...)   |

Sai tham số (thiếu `username`/`password`) trả `422`.

### `POST /login/async` — đăng nhập bất đồng bộ

Dùng khi client không muốn giữ kết nối lâu. Trả `202` kèm `job_id`, sau đó
poll `GET /login/status/{job_id}` (kết quả nằm trong `result`).

```bash
curl -X POST http://localhost:8000/login/async -d 'username=sv_xxx&password=xxx'
# {"success":true,"job_id":"...","status":"queued","status_url":"/login/status/..."}
curl http://localhost:8000/login/status/<job_id>
```

### `GET /health`

```json
{ "status": "ok" }
```

## Chạy local

Yêu cầu: Linux, Python 3.11+, Chromium của Patchright, và **Xvfb** nếu máy
không có màn hình (terminal/SSH/máy chủ).

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
patchright install chromium

# Chỉ cần trên máy không có GUI:
sudo apt-get install -y xvfb                 # Debian / Ubuntu
sudo dnf install -y xorg-x11-server-Xvfb     # Fedora / RHEL

python -m app            # hoặc: uvicorn app.main:app --host 0.0.0.0 --port 8000
```

App tự tìm màn hình theo thứ tự: `DISPLAY` đang dùng được → tự bật `Xvfb` →
(nếu không có Xvfb) fallback về headless kèm cảnh báo trong log.

Kiểm tra nhanh trên máy chủ không GUI:

```bash
env -u DISPLAY python -m app      # để trống DISPLAY: app tự bật Xvfb
curl -X POST http://localhost:8000/login \
     -H 'Content-Type: application/json' \
     -d '{"username":"sv_xxx","password":"xxx"}'
```

## Chạy bằng Docker

```bash
docker compose up -d --build
curl -X POST http://localhost:8000/login \
     -H 'Content-Type: application/json' \
     -d '{"username":"sv_xxx","password":"xxx"}'
```

Image đã cài sẵn Chromium + Xvfb; không cần map `DISPLAY`.

## Biến môi trường

| Biến                    | Mặc định                   | Mô tả                                                        |
| ----------------------- | -------------------------- | ------------------------------------------------------------ |
| `PORTAL_URL`            | `https://portal.ut.edu.vn` | URL portal                                                    |
| `PORTAL_TIMEZONE`       | `Asia/Ho_Chi_Minh`         | Múi giờ trình duyệt (Cloudflare chặn nếu lệch với IP)          |
| `TURNSTILE_TIMEOUT_SECONDS` | `300`                  | Thời gian tối đa chờ Turnstile nhả token (máy yếu cần lâu)     |
| `TURNSTILE_RETRY_SECONDS`   | `12`                   | Nhịp bấm lại nút Đăng nhập khi SPA báo chưa xác minh xong      |
| `LOGIN_ATTEMPTS`        | `1`                        | Số lần chạy lại toàn bộ flow khi vẫn fail Turnstile            |
| `NAV_TIMEOUT_MS`        | `60000`                    | Timeout mở trang portal                                       |
| `FORM_TIMEOUT_MS`       | `60000`                    | Timeout chờ form đăng nhập hiện ra                             |
| `HEADLESS`              | *(tắt)*                    | `1` = chạy headless thuần (Turnstile sẽ fail trên portal này)  |
| `XVFB_BINARY`           | `Xvfb`                     | Tên/đường dẫn binary Xvfb                                     |
| `XVFB_SCREEN`           | `1920x1080x24`             | Độ phân giải màn hình ảo                                      |
| `XVFB_DISPLAY_START`    | `99`                       | Số display bắt đầu dò để bật Xvfb                             |
| `DEBUG_SCREENSHOTS_DIR` | *(trống)*                  | Nếu đặt, lưu screenshot khi lỗi để debug                      |
| `HOST` / `PORT`         | `0.0.0.0` / `8000`         | Dùng khi chạy `python -m app`                                 |

## Lưu ý

- Mỗi request mở một Chromium riêng (headed, ẩn) → ~300–500MB RAM, ~5–10 giây.
- `Semaphore(1)` giới hạn **1 luồng đăng nhập đồng thời**; request thứ hai
  phải chờ. Cần throughput cao: scale thêm container.
- Token JWT được lấy từ response của SPA (và dự phòng từ `localStorage.account`)
  rồi trả về client; app **không** log mật khẩu/token (log chỉ ghi fingerprint
  token và username đã che).
- Turnstile sẽ từ chối hoàn tất nếu múi giờ trình duyệt lệch với vị trí IP của
  portal (ví dụ container mặc định UTC). Vì vậy app luôn emulate
  `PORTAL_TIMEZONE` (mặc định `Asia/Ho_Chi_Minh`) và bật SwiftShader
  (`--enable-unsafe-swiftshader`) để có WebGL trên máy chủ/container không GPU.
- Cloudflare đôi khi chọn subdomain challenge chỉ có bản ghi IPv6
  (`brunhild.challenges.cloudflare.com`); app map mọi
  `*.challenges.cloudflare.com` sang một IP anycast IPv4 có thể resolve được.
- Trên máy yếu (SBC ARM 4 core, 1.8GB RAM) Turnstile có thể mất 1–5 phút mới nhả
  token, trong khi SPA chỉ chờ 30s → app **chờ token qua DOM**
  (`input[name="cf-turnstile-response"]`) rồi mới bấm Đăng nhập, và retry nếu
  SPA báo lỗi xác minh. Vì vậy request `/login` có thể kéo dài vài phút trên
  phần cứng yếu; tăng `TURNSTILE_TIMEOUT_SECONDS` nếu cần. Nên chạy 1 request
  đồng thời và tránh để thiết bị quá tải.
- Nếu `HEADLESS=1` hoặc máy không có Xvfb: API vẫn chạy nhưng portal sẽ trả
  lỗi `stage: "turnstile"` — đó là giới hạn của Cloudflare, hãy cài Xvfb.
- Chỉ nên dùng cho mục đích hợp lệ (đăng nhập tài khoản của chính bạn).
