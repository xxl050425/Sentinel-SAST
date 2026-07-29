"""Windowless launcher for the local Sentinel SAST Flask app on Windows.

This module is intentionally separate from app.py so pythonw.exe can run the
server without a console.  It redirects stdout/stderr before Flask prints its
startup banner, which avoids pythonw's invalid standard-stream handles.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent
INSTANCE = ROOT / "instance"
INSTANCE.mkdir(exist_ok=True)

os.environ.setdefault("SENTINEL_AUTO_CVE_SYNC", "0")
os.environ.setdefault("SENTINEL_OFFLINE", "1")
os.environ.setdefault("SENTINEL_HOST", "127.0.0.1")
os.environ.setdefault("PORT", "8765")

stdout_log = (INSTANCE / "server_stdout_current.log").open("a", encoding="utf-8", buffering=1)
stderr_log = (INSTANCE / "server_stderr_current.log").open("a", encoding="utf-8", buffering=1)
sys.stdout = stdout_log
sys.stderr = stderr_log

from app import app  # noqa: E402


if __name__ == "__main__":
    app.run(
        host=os.environ.get("SENTINEL_HOST", "127.0.0.1"),
        port=int(os.environ.get("PORT", "8765")),
        debug=False,
        threaded=True,
        use_reloader=False,
    )
