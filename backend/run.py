"""
SecureData Backend Entrypoint
-----------------------------
Runs the Flask development server on port 5001 (configurable via PORT env var)
to avoid macOS AirPlay Receiver conflicts on port 5000.

Usage:
    backend/.venv/bin/python backend/run.py
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

# Ensure `backend/` is importable when executed from project root
BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import create_app  # noqa: E402

app = create_app()

if __name__ == "__main__":
    port = int(os.getenv("PORT", "5001"))
    debug = os.getenv("FLASK_DEBUG", "0") == "1"
    print(f"SecureData DLP API starting on http://127.0.0.1:{port}")
    app.run(host="127.0.0.1", port=port, debug=debug)
