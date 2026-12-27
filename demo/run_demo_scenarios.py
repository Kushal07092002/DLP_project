#!/usr/bin/env python3
"""
Optional Synthetic Demo Scenario Runner
---------------------------------------
Exercises the live SecureData Flask API (default http://127.0.0.1:5001) using
strictly synthetic data to populate real database records for demonstration.

This script is NEVER run automatically during database initialization — the
application always starts with a genuinely empty database until real scans occur.

Usage:
    backend/.venv/bin/python demo/run_demo_scenarios.py
    backend/.venv/bin/python demo/run_demo_scenarios.py --in-process
"""

from __future__ import annotations

import json
import mimetypes
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from uuid import uuid4

BASE_URL = os.getenv("SECUREDATA_API_URL", "http://127.0.0.1:5001").rstrip("/")
EXT_KEY = os.getenv("EXTENSION_API_KEY", "securedata-dev-extension-key-change-me")
SAMPLE_DIR = Path(__file__).resolve().parent / "sample_files"
IN_PROCESS = "--in-process" in sys.argv
_TEST_CLIENT = None


def _get_test_client():
    global _TEST_CLIENT
    if _TEST_CLIENT is None:
        backend_dir = Path(__file__).resolve().parent.parent / "backend"
        if str(backend_dir) not in sys.path:
            sys.path.insert(0, str(backend_dir))
        from app import create_app

        _TEST_CLIENT = create_app().test_client()
    return _TEST_CLIENT


def post_json(path: str, payload: dict) -> dict:
    if IN_PROCESS:
        resp = _get_test_client().post(
            path,
            json=payload,
            headers={"X-Extension-Key": EXT_KEY},
        )
        return resp.get_json()

    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{BASE_URL}{path}",
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-Extension-Key": EXT_KEY,
        },
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def post_file(file_path: Path, website: str, employee_code: str) -> tuple[int, dict]:
    if IN_PROCESS:
        import io

        resp = _get_test_client().post(
            "/api/scan/file",
            data={
                "website": website,
                "employee_code": employee_code,
                "event_type": "file_upload",
                "file": (io.BytesIO(file_path.read_bytes()), file_path.name),
            },
            content_type="multipart/form-data",
            headers={"X-Extension-Key": EXT_KEY},
        )
        return resp.status_code, resp.get_json()

    boundary = f"----SecureDataBoundary{uuid4().hex}"
    mime = mimetypes.guess_type(file_path.name)[0] or "application/octet-stream"
    file_bytes = file_path.read_bytes()

    parts = [
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"website\"\r\n\r\n{website}\r\n".encode(),
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"employee_code\"\r\n\r\n{employee_code}\r\n".encode(),
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"event_type\"\r\n\r\nfile_upload\r\n".encode(),
        (
            f"--{boundary}\r\n"
            f"Content-Disposition: form-data; name=\"file\"; filename=\"{file_path.name}\"\r\n"
            f"Content-Type: {mime}\r\n\r\n"
        ).encode()
        + file_bytes
        + f"\r\n--{boundary}--\r\n".encode(),
    ]
    body = b"".join(parts)
    req = urllib.request.Request(
        f"{BASE_URL}/api/scan/file",
        data=body,
        method="POST",
        headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "X-Extension-Key": EXT_KEY,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def main() -> None:
    print(f"Sending synthetic demo scenarios to {BASE_URL} ...")

    # Record live extension heartbeat so dashboard shows Active badge
    post_json(
        "/api/health/extension-heartbeat",
        {"employee_code": "EMP-1001", "monitoring_enabled": True, "extension_version": "1.0.0"},
    )

    text_scenarios = [
        ("Clean internal note", "Quarterly roadmap alignment meeting confirmed for Monday.", "internal.company.local", "EMP-1001"),
        ("Email only (low risk)", "Please share the deck with synthetic.user@example.com.", "portal.acxiom.com", "EMP-1001"),
        ("Phone + email (medium)", "Call Aarav Demo at +91 98765 43210 or email aarav@example.com.", "support-vendor.org", "EMP-1042"),
        ("Aadhaar-like + keyword", "Confidential client record referencing 2345 6789 0123.", "external-docs.net", "EMP-1088"),
        ("Card + customer ID", "CUST-90421 test billing card 4532 0151 1283 0366 internal use only.", "cloud-share.example", "EMP-1042"),
        ("Restricted domain", "Quick plain note without PII pasted to restricted site.", "https://pastebin.com/raw/demo", "EMP-1104"),
    ]

    for name, text, website, emp in text_scenarios:
        res = post_json(
            "/api/scan/text",
            {"text": text, "website": website, "employee_code": emp, "event_type": "form_submit"},
        )
        print(f"[TEXT] {name:<26} -> {res['action']:<5} (score={res['risk_score']}, {res['severity']})")

    if SAMPLE_DIR.exists():
        for fname, website, emp in [
            ("clean_notes.txt", "internal.company.local", "EMP-1001"),
            ("synthetic_contacts.csv", "partner-drop.org", "EMP-1042"),
            ("synthetic_customer_report.pdf", "external-cloud.example", "EMP-1088"),
            ("synthetic_billing.xlsx", "wetransfer.com", "EMP-1104"),
            ("unsupported_archive.bin", "external-cloud.example", "EMP-1088"),
        ]:
            fp = SAMPLE_DIR / fname
            if fp.exists():
                code, res = post_file(fp, website, emp)
                action = res.get("action", "REJECTED")
                score = res.get("risk_score", 50)
                print(f"[FILE] {fname:<30} -> HTTP {code} / {action} (score={score})")

    print("Synthetic demo scenarios completed.")


if __name__ == "__main__":
    main()
