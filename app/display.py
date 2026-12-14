"""Provision an X display so a headed Chromium can run from a no-GUI terminal.

Cloudflare Turnstile never completes in a truly headless browser (the widget
stays pending and the SPA refuses to submit), but a headed Chromium needs an X
server. On a headless machine/container there is no real screen, so this module
starts a private ``Xvfb`` instance (a virtual, invisible screen) and points
``DISPLAY`` at it. The browser then runs "headed" while no window is ever shown.

Resolution order:

1. ``HEADLESS=1`` -> force headless Chromium (no display effort at all).
2. An already usable ``DISPLAY`` (desktop session, ``ssh -X``, docker host...) ->
   reuse it.
3. A usable ``Xvfb`` binary -> start one on a free display and reuse it for the
   whole process lifetime.
4. Nothing available -> warn and fall back to headless Chromium, which lets the
   API start (and answer with a clear ``turnstile`` failure) instead of crashing.

Relevant environment variables:

``HEADLESS``            force headless mode (``1``/``true``/``yes``)
``XVFB_BINARY``         Xvfb executable name/path (default ``Xvfb``)
``XVFB_SCREEN``         Xvfb geometry (default ``1920x1080x24``)
``XVFB_DISPLAY_START``  first display number to try (default ``99``)
"""

from __future__ import annotations

import atexit
import logging
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass

logger = logging.getLogger("login.display")

_TRUE = {"1", "true", "yes", "on"}

#: A usable X display, or the decision to run headless.
@dataclass(frozen=True)
class DisplayInfo:
    display: str | None
    headless: bool
    mode: str  # "existing" | "xvfb" | "headless"

    def describe(self) -> str:
        if self.headless:
            return "headless Chromium (no display)"
        return f"headed Chromium on {self.display} ({self.mode})"


_LOCK = threading.Lock()
_INFO: DisplayInfo | None = None
_XVFB: subprocess.Popen[bytes] | None = None


def _env_flag(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in _TRUE


def _socket_path(display: str) -> str | None:
    match = re.match(r"^(?P<host>[^:]*):(?P<num>\d+)(?:\.\d+)?$", display.strip())
    if not match:
        return None
    return f"/tmp/.X11-unix/X{match.group('num')}"


def _display_usable(display: str) -> bool:
    """Return True when ``display`` points at a live X server."""
    if not display or ":" not in display:
        return False
    # Non-Linux hosts (Windows/macOS) own a real GUI session by definition.
    if sys.platform != "linux":
        return True

    match = re.match(r"^(?P<host>[^:]*):(?P<num>\d+)(?:\.\d+)?$", display.strip())
    if not match:
        return False

    xset = shutil.which("xset")
    if xset:
        try:
            probe = subprocess.run(
                [xset, "-display", display, "q"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            return probe.returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    # No xset available: a local display must expose its unix socket, a remote
    # one cannot be probed so we trust the variable.
    if match.group("host") in ("", "unix"):
        socket_path = _socket_path(display)
        return bool(socket_path) and os.path.exists(socket_path)
    return True


def _start_xvfb() -> tuple[subprocess.Popen[bytes], str] | None:
    """Start a private Xvfb instance on the first free display number."""
    binary = shutil.which(os.getenv("XVFB_BINARY", "Xvfb"))
    if not binary:
        logger.warning("Xvfb binary not found (%s)", os.getenv("XVFB_BINARY", "Xvfb"))
        return None

    screen = os.getenv("XVFB_SCREEN", "1920x1080x24")
    try:
        first = int(os.getenv("XVFB_DISPLAY_START", "99"))
    except ValueError:
        first = 99

    for number in range(first, first + 32):
        display = f":{number}"
        socket_path = f"/tmp/.X11-unix/X{number}"
        if os.path.exists(socket_path) or os.path.exists(f"/tmp/.X{number}-lock"):
            continue

        command = [binary, display, "-screen", "0", screen, "-nolisten", "tcp", "-ac"]
        try:
            process = subprocess.Popen(
                command,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        except OSError:
            logger.warning("Could not start Xvfb on %s", display, exc_info=True)
            return None

        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if process.poll() is not None:
                break
            if os.path.exists(socket_path):
                time.sleep(0.3)  # give the server a moment to accept clients
                logger.info("Started Xvfb on %s (screen %s)", display, screen)
                return process, display
            time.sleep(0.1)

        try:
            process.terminate()
            process.wait(timeout=5)
        except Exception:  # pragma: no cover - best effort cleanup
            pass

    return None


def ensure_display() -> DisplayInfo:
    """Return the display decision for this process, provisioning Xvfb if needed."""
    global _INFO, _XVFB

    with _LOCK:
        if _INFO is not None:
            return _INFO

        if _env_flag("HEADLESS"):
            info = DisplayInfo(display=None, headless=True, mode="headless")
        elif sys.platform != "linux":
            # Windows/macOS always run inside a real GUI session.
            current = os.getenv("DISPLAY", "").strip() or None
            info = DisplayInfo(display=current, headless=False, mode="existing")
        else:
            current = os.getenv("DISPLAY", "").strip()
            if _display_usable(current):
                info = DisplayInfo(display=current, headless=False, mode="existing")
            else:
                started = _start_xvfb()
                if started is not None:
                    _XVFB, display = started
                    os.environ["DISPLAY"] = display
                    info = DisplayInfo(display=display, headless=False, mode="xvfb")
                else:
                    logger.warning(
                        "No usable X display and no Xvfb available; falling back to "
                        "headless Chromium. Cloudflare Turnstile will most likely fail: "
                        "install xvfb (e.g. `apt-get install xvfb`) on this machine."
                    )
                    info = DisplayInfo(display=None, headless=True, mode="headless")

        _INFO = info
        logger.info("Browser will use %s", info.describe())
        return info


def shutdown_display() -> None:
    """Stop a private Xvfb instance (safe to call more than once)."""
    global _XVFB, _INFO

    process = _XVFB
    _XVFB = None
    if process is None:
        return

    logger.info("Stopping private Xvfb instance")
    try:
        process.terminate()
        process.wait(timeout=10)
    except Exception:  # pragma: no cover - best effort cleanup
        try:
            process.kill()
        except Exception:
            pass


def reset_display() -> None:
    """Forget the cached decision (used by tests)."""
    global _INFO
    with _LOCK:
        _INFO = None


atexit.register(shutdown_display)
