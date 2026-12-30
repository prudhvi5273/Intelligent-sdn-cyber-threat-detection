"""One-command Windows launcher: starts Windows SDN Controller, Live Dashboard, and opens browser."""

from __future__ import annotations

import os
import sys
import threading
import time
import webbrowser
from pathlib import Path

import uvicorn

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


def _open_browser_when_ready(url: str) -> None:
    time.sleep(1.5)
    webbrowser.open(url)


def main() -> None:
    host = os.getenv("DASHBOARD_HOST", "127.0.0.1")
    port = int(os.getenv("PORT", os.getenv("DASHBOARD_PORT", "8000")))
    url = f"http://{host}:{port}"

    print("=" * 68)
    print("  Intelligent Cyber Threat Detection & SDN Mitigation (Windows Mode)")
    print(f"  Dashboard URL : {url}")
    print("  SDN REST API  : http://127.0.0.1:8080/ids/status")
    print("=" * 68)

    threading.Thread(target=_open_browser_when_ready, args=(url,), daemon=True).start()
    uvicorn.run("src.dashboard.app:app", host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()
