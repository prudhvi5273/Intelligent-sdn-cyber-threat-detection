"""One-command Windows launcher: starts Windows SDN Controller, Live Dashboard, and opens browser."""

from __future__ import annotations

import os
import socket
import sys
import threading
import time
import webbrowser
from pathlib import Path

import uvicorn

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


def _pick_free_port(host: str, preferred: int) -> int:
    for port in (preferred, 8001, 8050, 0):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind((host, port))
            return int(sock.getsockname()[1])
        except OSError:
            continue
        finally:
            sock.close()
    return preferred


def _open_browser_when_ready(host: str, port: int, url: str, timeout_sec: float = 45.0) -> None:
    """Wait until uvicorn is actually listening on (host, port) before opening the browser."""
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if sock.connect_ex((host, port)) == 0:
                webbrowser.open(url)
                return
        finally:
            sock.close()
        time.sleep(0.4)


def main() -> None:
    host = os.getenv("DASHBOARD_HOST", "127.0.0.1")
    preferred_port = int(os.getenv("PORT", os.getenv("DASHBOARD_PORT", "8000")))
    port = _pick_free_port(host, preferred_port)
    url = f"http://{host}:{port}"

    print("=" * 68)
    print("  Intelligent Cyber Threat Detection & SDN Mitigation (Windows Mode)")
    print(f"  Starting server (loading PyTorch + FastAPI, please wait a few seconds)...")
    print(f"  Dashboard URL : {url}")
    print("=" * 68)

    threading.Thread(
        target=_open_browser_when_ready,
        args=(host, port, url),
        daemon=True,
    ).start()
    uvicorn.run("src.dashboard.app:app", host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()
