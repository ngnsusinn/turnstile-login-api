#!/usr/bin/env bash
# Container entrypoint. Xvfb is provisioned by the application itself
# (app/display.py) when no usable DISPLAY is present, so the API also works
# outside this container on a plain, GUI-less terminal.
set -euo pipefail

exec uvicorn app.main:app --host 0.0.0.0 --port "${PORT:-8000}" --workers 1
