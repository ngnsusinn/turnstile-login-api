FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    DISPLAY=:99 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

# --- System deps cho Chromium + Xvfb ---
RUN apt-get update && apt-get install -y --no-install-recommends \
        xvfb \
        x11-utils \
        ca-certificates \
        fonts-liberation \
        libasound2 \
        libatk-bridge2.0-0 \
        libatk1.0-0 \
        libatspi2.0-0 \
        libcairo2 \
        libcups2 \
        libdbus-1-3 \
        libdrm2 \
        libgbm1 \
        libglib2.0-0 \
        libgtk-3-0 \
        libnspr4 \
        libnss3 \
        libpango-1.0-0 \
        libx11-6 \
        libxcb1 \
        libxcomposite1 \
        libxdamage1 \
        libxext6 \
        libxfixes3 \
        libxkbcommon0 \
        libxrandr2 \
        wget \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# --- Python deps ---
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# --- Patchright browser ---
RUN patchright install chromium \
    && patchright install-deps chromium \
    && rm -rf /var/lib/apt/lists/* /root/.cache

# --- Non-root user ---
RUN useradd -m -u 1000 appuser \
    && mkdir -p /ms-playwright \
    && chown -R appuser:appuser /app /ms-playwright

# --- App code ---
COPY --chown=appuser:appuser app/ ./app/
COPY --chown=appuser:appuser entrypoint.sh ./entrypoint.sh
RUN chmod +x ./entrypoint.sh

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8000/health || exit 1

ENTRYPOINT ["./entrypoint.sh"]