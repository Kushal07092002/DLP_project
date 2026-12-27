"""Integration tests covering Flask REST API, auth, SQLite persistence, analytics, and audit export."""
from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pytest

BACKEND_ROOT = Path(__file__).resolve().parent.parent
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app import create_app  # noqa: E402
from app.config import TestConfig  # noqa: E402


@pytest.fixture()
def client():
    app = create_app(TestConfig)
    with app.test_client() as test_client:
        yield test_client


def _admin_headers(client):
    resp = client.post(
        "/api/auth/login",
        json={"username": TestConfig.ADMIN_USERNAME, "password": TestConfig.ADMIN_DEFAULT_PASSWORD},
    )
    assert resp.status_code == 200
    token = resp.get_json()["token"]
    return {"Authorization": f"Bearer {token}"}


def _ext_headers():
    return {"X-Extension-Key": TestConfig.EXTENSION_API_KEY}


def test_health_and_empty_db_analytics(client):
    h = client.get("/api/health")
    assert h.status_code == 200
    assert h.get_json()["database"] == "connected"
    assert h.get_json()["database_engine"] == "sqlite"

    headers = _admin_headers(client)
    ov = client.get("/api/analytics/overview", headers=headers)
    assert ov.status_code == 200
    data = ov.get_json()
    # Fresh database should start with zero recorded incidents
    assert data["summary"]["total_events"] == 0
    assert data["recent_incidents"] == []
    assert data["activity_trend"] == []


def test_auth_protection_on_admin_routes(client):
    assert client.get("/api/incidents").status_code == 401
    assert client.get("/api/policies").status_code == 401
    assert client.get("/api/analytics/overview").status_code == 401
    assert client.post("/api/scan/text", json={"text": "hi"}).status_code == 401


def test_init_database_is_idempotent():
    from migrations.init_db import init_database

    app = create_app(TestConfig)
    # Calling init_database repeatedly must succeed cleanly without IntegrityError
    init_database(app)
    init_database(app)
    with app.test_client() as c:
        assert c.get("/api/health").status_code == 200


def test_full_scan_to_incident_analytics_and_audit_flow(client):
    ext = _ext_headers()
    admin = _admin_headers(client)

    # 1. Clean submission -> ALLOW
    r1 = client.post(
        "/api/scan/text",
        headers=ext,
        json={"text": "Meeting notes for tomorrow.", "website": "internal.company.local", "employee_code": "EMP-2001"},
    )
    assert r1.status_code == 200
    assert r1.get_json()["action"] == "ALLOW"

    # 2. Restricted website -> BLOCK
    r2 = client.post(
        "/api/scan/text",
        headers=ext,
        json={"text": "Just a quick note", "website": "https://pastebin.com/raw/test", "employee_code": "EMP-2002"},
    )
    assert r2.status_code == 200
    assert r2.get_json()["action"] == "BLOCK"

    # 3. High-risk multi-pattern text -> BLOCK & zero raw PII stored
    raw_secret = "2345 6789 0123"
    r3 = client.post(
        "/api/scan/text",
        headers=ext,
        json={
            "text": f"Confidential report for {raw_secret} contact demo@example.com",
            "website": "external-site.org",
            "employee_code": "EMP-2003",
        },
    )
    assert r3.status_code == 200
    assert r3.get_json()["action"] == "BLOCK"
    assert raw_secret not in json.dumps(r3.get_json())

    # 4. File upload scan (TXT with phone)
    r4 = client.post(
        "/api/scan/file",
        headers=ext,
        data={
            "website": "cloud.example.com",
            "employee_code": "EMP-2001",
            "file": (io.BytesIO(b"Call 9876543210 for update"), "memo.txt"),
        },
        content_type="multipart/form-data",
    )
    assert r4.status_code == 200
    assert r4.get_json()["action"] == "WARN"

    # 5. Overview reflects exact DB counts (4 total events)
    ov = client.get("/api/analytics/overview", headers=admin).get_json()
    assert ov["summary"]["total_events"] == 4
    assert ov["summary"]["allowed_events"] == 1
    assert ov["summary"]["warning_events"] == 1
    assert ov["summary"]["blocked_events"] == 2

    # 6. Incident list & detail never contain raw PII
    inc_list = client.get("/api/incidents?action=BLOCK", headers=admin).get_json()
    assert inc_list["total"] == 2
    first_id = inc_list["items"][0]["id"]
    detail = client.get(f"/api/incidents/{first_id}", headers=admin).get_json()
    assert raw_secret not in json.dumps(detail)

    # 7. Update status & verify audit CSV export works
    patch_resp = client.patch(
        f"/api/incidents/{first_id}",
        headers=admin,
        json={"status": "Investigating"},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.get_json()["incident"]["status"] == "Investigating"

    csv_resp = client.get("/api/audit-logs/export", headers=admin)
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.content_type
    assert "EMP-2003" in csv_resp.get_data(as_text=True)


def test_policy_config_validation_and_invalid_scan_payload(client):
    admin = _admin_headers(client)
    ext = _ext_headers()

    # Invalid threshold order rejected
    bad_cfg = client.put(
        "/api/policies/config",
        headers=admin,
        json={"risk_thresholds": {"warn_threshold": 60, "block_threshold": 40}},
    )
    assert bad_cfg.status_code == 400

    # Valid update persists
    good_cfg = client.put(
        "/api/policies/config",
        headers=admin,
        json={
            "risk_thresholds": {"warn_threshold": 25, "block_threshold": 55, "restricted_domain_weight": 35},
            "confidential_keywords": ["project aurora", "confidential"],
            "approved_websites": ["acxiom.com"],
            "restricted_websites": ["pastebin.com", "leakbox.example"],
        },
    )
    assert good_cfg.status_code == 200
    assert "project aurora" in good_cfg.get_json()["config"]["confidential_keywords"]

    # Invalid JSON type in scan text rejected cleanly without 500 error
    bad_scan = client.post("/api/scan/text", headers=ext, json={"text": 12345})
    assert bad_scan.status_code == 400


def test_monitoring_disabled_and_extension_heartbeat(client):
    admin = _admin_headers(client)
    ext = _ext_headers()

    # Heartbeat recorded cleanly
    hb = client.post(
        "/api/health/extension-heartbeat",
        headers=ext,
        json={"employee_code": "EMP-1001", "monitoring_enabled": True, "extension_version": "1.0.0"},
    )
    assert hb.status_code == 200
    health = client.get("/api/health").get_json()
    assert health["extension"]["connected"] is True

    # Pause global monitoring
    client.put("/api/settings", headers=admin, json={"monitoring_enabled": False})
    scan = client.post(
        "/api/scan/text",
        headers=ext,
        json={"text": "4532 0151 1283 0366 confidential", "website": "pastebin.com"},
    )
    assert scan.status_code == 200
    assert scan.get_json()["monitoring_enabled"] is False
    assert scan.get_json()["action"] == "ALLOW"


def test_admin_signup_flow_and_validation(client):
    # Invalid username rejected
    bad_user = client.post(
        "/api/auth/signup",
        json={"username": "bad user!", "name": "Test User", "password": "Password123"},
    )
    assert bad_user.status_code == 400

    # Weak / short password rejected
    weak_pw = client.post(
        "/api/auth/signup",
        json={"username": "priya.admin", "name": "Priya Sharma", "password": "short"},
    )
    assert weak_pw.status_code == 400

    # Successful signup returns 201 + valid admin bearer token
    ok = client.post(
        "/api/auth/signup",
        json={"username": "priya.admin", "name": "Priya Sharma", "password": "SecurePassword9"},
    )
    assert ok.status_code == 201
    payload = ok.get_json()
    assert payload["user"]["employee_code"] == "priya.admin"
    assert payload["user"]["role"] == "admin"
    assert "password_hash" not in json.dumps(payload)

    new_headers = {"Authorization": f"Bearer {payload['token']}"}
    me = client.get("/api/auth/me", headers=new_headers)
    assert me.status_code == 200
    assert me.get_json()["user"]["name"] == "Priya Sharma"

    ov = client.get("/api/analytics/overview", headers=new_headers)
    assert ov.status_code == 200

    # Duplicate username (different case) rejected with 409
    dup = client.post(
        "/api/auth/signup",
        json={"username": "PRIYA.ADMIN", "name": "Duplicate User", "password": "SecurePassword9"},
    )
    assert dup.status_code == 409

    # Audit log captures admin_signup event
    logs = client.get("/api/audit-logs?search=priya.admin", headers=new_headers).get_json()
    assert logs["total"] >= 1
    assert any(row["event_type"] == "admin_signup" for row in logs["items"])


def test_admin_signup_then_login_roundtrip(client):
    signup_resp = client.post(
        "/api/auth/signup",
        json={
            "username": "Kushal09",
            "name": "Kushal Khawas",
            "organization_name": "Tezpur University",
            "password": "SecurePassword9",
        },
    )
    assert signup_resp.status_code == 201

    # Exact username login succeeds
    login_exact = client.post(
        "/api/auth/login",
        json={"username": "Kushal09", "password": "SecurePassword9"},
    )
    assert login_exact.status_code == 200
    data = login_exact.get_json()
    assert data["token"]
    assert data["user"]["employee_code"] == "Kushal09"
    assert data["organization"]["name"] == "Tezpur University"

    # Case-insensitive username login also succeeds
    login_lower = client.post(
        "/api/auth/login",
        json={"username": "kushal09", "password": "SecurePassword9"},
    )
    assert login_lower.status_code == 200
    assert login_lower.get_json()["user"]["employee_code"] == "Kushal09"

    # Wrong password returns 401 Invalid credentials.
    login_bad = client.post(
        "/api/auth/login",
        json={"username": "Kushal09", "password": "WrongPassword9"},
    )
    assert login_bad.status_code == 401
    assert login_bad.get_json()["error"] == "Invalid credentials."


def test_signup_invite_code_enforcement():
    class InviteConfig(TestConfig):
        SIGNUP_INVITE_CODE = "ACXIOM-DEMO-2026"

    app = create_app(InviteConfig)
    with app.test_client() as invite_client:
        cfg = invite_client.get("/api/auth/signup-config")
        assert cfg.status_code == 200
        assert cfg.get_json()["invite_required"] is True

        missing = invite_client.post(
            "/api/auth/signup",
            json={"username": "guest1", "name": "Guest One", "password": "ValidPassword1"},
        )
        assert missing.status_code == 403

        wrong = invite_client.post(
            "/api/auth/signup",
            json={
                "username": "guest1",
                "name": "Guest One",
                "password": "ValidPassword1",
                "invite_code": "WRONG-CODE",
            },
        )
        assert wrong.status_code == 403

        allowed = invite_client.post(
            "/api/auth/signup",
            json={
                "username": "guest1",
                "name": "Guest One",
                "password": "ValidPassword1",
                "invite_code": "ACXIOM-DEMO-2026",
            },
        )
        assert allowed.status_code == 201
        assert allowed.get_json()["user"]["employee_code"] == "guest1"


def test_multitenant_organization_isolation_and_extension_download(client):
    import zipfile

    # Sign up two separate organizations
    a_resp = client.post(
        "/api/auth/signup",
        json={
            "organization_name": "Alpha Corp",
            "username": "alpha.admin",
            "name": "Alpha Admin",
            "password": "AlphaPassword1",
        },
    )
    b_resp = client.post(
        "/api/auth/signup",
        json={
            "organization_name": "Beta Corp",
            "username": "beta.admin",
            "name": "Beta Admin",
            "password": "BetaPassword1",
        },
    )
    assert a_resp.status_code == 201 and b_resp.status_code == 201
    a_headers = {"Authorization": f"Bearer {a_resp.get_json()['token']}"}
    b_headers = {"Authorization": f"Bearer {b_resp.get_json()['token']}"}

    a_settings = client.get("/api/settings", headers=a_headers).get_json()
    b_settings = client.get("/api/settings", headers=b_headers).get_json()
    a_key = a_settings["organization"]["extension_api_key"]
    b_key = b_settings["organization"]["extension_api_key"]
    assert a_key != b_key

    # Scan under Alpha Corp's extension key
    scan_a = client.post(
        "/api/scan/text",
        headers={"X-Extension-Key": a_key},
        json={
            "text": "Confidential 2345 6789 0123",
            "website": "external.example",
            "employee_code": "EMP-PC01",
        },
    )
    assert scan_a.status_code == 200
    assert scan_a.get_json()["action"] == "BLOCK"

    # Alpha sees 1 event; Beta sees 0 events
    ov_a = client.get("/api/analytics/overview", headers=a_headers).get_json()
    ov_b = client.get("/api/analytics/overview", headers=b_headers).get_json()
    assert ov_a["summary"]["total_events"] == 1
    assert ov_b["summary"]["total_events"] == 0

    # Beta cannot fetch Alpha's incident by ID (404)
    a_inc_id = client.get("/api/incidents", headers=a_headers).get_json()["items"][0]["id"]
    assert client.get(f"/api/incidents/{a_inc_id}", headers=b_headers).status_code == 404

    # Policy changes in Alpha do not affect Beta
    client.put(
        "/api/policies/config",
        headers=a_headers,
        json={"confidential_keywords": ["alpha-only-secret"]},
    )
    assert "alpha-only-secret" in client.get("/api/policies/config", headers=a_headers).get_json()["confidential_keywords"]
    assert "alpha-only-secret" not in client.get("/api/policies/config", headers=b_headers).get_json()["confidential_keywords"]

    # Pre-configured extension .zip download embeds Alpha's API key
    dl = client.get("/api/extension/download", headers=a_headers)
    assert dl.status_code == 200
    assert "application/zip" in dl.content_type
    with zipfile.ZipFile(io.BytesIO(dl.data)) as zf:
        bg_js = zf.read("scripts/background.js").decode("utf-8")
        assert a_key in bg_js
        assert b_key not in bg_js

    # Rotating Alpha's key invalidates old key and enables new key
    rot = client.post("/api/settings/rotate-key", headers=a_headers)
    assert rot.status_code == 200
    new_a_key = rot.get_json()["extension_api_key"]
    assert new_a_key != a_key
    assert client.post("/api/scan/text", headers={"X-Extension-Key": a_key}, json={"text": "hi"}).status_code == 401
    assert client.post("/api/scan/text", headers={"X-Extension-Key": new_a_key}, json={"text": "hi"}).status_code == 200
