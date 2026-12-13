#!/usr/bin/env bash
set -euo pipefail

# Khởi động Xvfb — cung cấp màn hình ảo :99 cho Chromium headful
echo "[entrypoint] starting Xvfb on :99 ..."
Xvfb :99 -screen 0 1920x1080x24 -nolisten tcp &
XVFB_PID=$!

# Chờ Xvfb sẵn sàng
for i in $(seq 1 20); do
    if xdpyinfo -display :99 >/dev/null 2>&1; then
        echo "[entrypoint] Xvfb ready."
        break
    fi
    sleep 0.5
done

export DISPLAY=:99

# Dọn dẹp khi container dừng
trap 'echo "[entrypoint] stopping ..."; kill -TERM $XVFB_PID 2>/dev/null || true' SIGTERM SIGINT

exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 1