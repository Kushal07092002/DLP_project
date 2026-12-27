"""
Health, Extension Heartbeat, Settings & Pre-Configured Extension Download
-------------------------------------------------------------------------
- GET  /api/health                      -> Public backend & DB health check
- GET  /api/health/status               -> Authenticated org extension status
- POST /api/health/extension-heartbeat  -> Per-org heartbeat + policy cache sync
- GET  /api/settings                    -> Org settings + extension API key (admin)
- PUT  /api/settings                    -> Update org monitoring & retention (admin)
- POST /api/settings/rotate-key         -> Rotate org extension API key (admin)
- POST /api/settings/retention-cleanup  -> Purge expired records for THIS org (admin)
- GET  /api/extension/download          -> Download pre-configured extension .zip (admin)
"""

from __future__ import annotations

import io
import json
import os
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from flask import Blueprint, Response, current_app, g, jsonify, request
from sqlalchemy import text

from app.extensions import db
from app.models.organization import Organization, generate_org_api_key
from app.services.auth_service import require_admin, require_extension_key
from app.services.detection_engine import DEFAULT_CONFIDENTIAL_KEYWORDS
from app.services.incident_service import (
    get_setting,
    log_audit_event,
    purge_expired_records,
    set_setting,
)
from app.services.policy_engine import DEFAULT_RESTRICTED_WEBSITES

health_bp = Blueprint("health", __name__, url_prefix="/api")

EXTENSION_DIR = Path(__file__).resolve().parent.parent.parent.parent / "extension"


def _extension_status(org_id: int) -> dict:
    heartbeat = get_setting("extension_last_seen", None, org_id=org_id)
    if not isinstance(heartbeat, dict) or not heartbeat.get("timestamp"):
        return {
            "connected": False,
            "last_seen": None,
            "employee_code": None,
            "monitoring_enabled": bool(get_setting("monitoring_enabled", True, org_id=org_id)),
            "extension_version": None,
        }

    try:
        seen_dt = datetime.fromisoformat(heartbeat["timestamp"].replace("Z", "+00:00"))
        age_seconds = (datetime.now(timezone.utc) - seen_dt).total_seconds()
        connected = age_seconds <= 300
    except ValueError:
        connected = False

    return {
        "connected": connected,
        "last_seen": heartbeat.get("timestamp"),
        "employee_code": heartbeat.get("employee_code"),
        "monitoring_enabled": heartbeat.get("monitoring_enabled", True),
        "extension_version": heartbeat.get("extension_version"),
    }


@health_bp.get("/health")
def health_check():
    """Return public service status and database connectivity."""
    db_ok = True
    try:
        db.session.execute(text("SELECT 1"))
    except Exception:
        db_ok = False

    default_org = Organization.query.filter_by(slug="default").first() if db_ok else None
    ext_info = (
        _extension_status(default_org.id)
        if default_org
        else {"connected": False, "last_seen": None}
    )

    return jsonify(
        {
            "status": "ok" if db_ok else "degraded",
            "service": current_app.config.get("APP_NAME", "SecureData DLP"),
            "version": current_app.config.get("APP_VERSION", "1.0.0"),
            "database": "connected" if db_ok else "error",
            "database_engine": db.engine.dialect.name if db_ok else None,
            "extension": ext_info,
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
    ), (200 if db_ok else 503)


@health_bp.get("/health/status")
@require_admin
def org_health_status():
    """Return backend connectivity plus the logged-in organization's extension status."""
    db_ok = True
    try:
        db.session.execute(text("SELECT 1"))
    except Exception:
        db_ok = False

    return jsonify(
        {
            "status": "ok" if db_ok else "degraded",
            "database": "connected" if db_ok else "error",
            "monitoring_enabled": bool(get_setting("monitoring_enabled", True, org_id=g.org_id)),
            "extension": _extension_status(g.org_id),
            "organization": g.organization.to_dict(include_key=False),
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
    ), (200 if db_ok else 503)


@health_bp.post("/health/extension-heartbeat")
@require_extension_key
def extension_heartbeat():
    """Record a live heartbeat for the organization owning `X-Extension-Key`."""
    data = request.get_json(silent=True) or {}
    payload = {
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "employee_code": str(data.get("employee_code", "EMP-1001"))[:64],
        "monitoring_enabled": bool(data.get("monitoring_enabled", True)),
        "extension_version": str(data.get("extension_version", "1.0.0"))[:32],
    }
    set_setting("extension_last_seen", payload, org_id=g.org_id)
    return jsonify(
        {
            "status": "recorded",
            "organization": g.organization.name,
            "heartbeat": payload,
            "monitoring_enabled": bool(get_setting("monitoring_enabled", True, org_id=g.org_id)),
            "restricted_websites": get_setting(
                "restricted_websites", list(DEFAULT_RESTRICTED_WEBSITES), org_id=g.org_id
            ),
            "confidential_keywords": get_setting(
                "confidential_keywords", list(DEFAULT_CONFIDENTIAL_KEYWORDS), org_id=g.org_id
            ),
        }
    ), 200


@health_bp.get("/settings")
@require_admin
def get_settings():
    """Return tenant settings, extension status, and this org's extension API key."""
    return jsonify(
        {
            "service": current_app.config.get("APP_NAME", "SecureData DLP"),
            "version": current_app.config.get("APP_VERSION", "1.0.0"),
            "organization": g.organization.to_dict(include_key=True),
            "monitoring_enabled": bool(get_setting("monitoring_enabled", True, org_id=g.org_id)),
            "data_retention_days": int(
                get_setting(
                    "data_retention_days",
                    current_app.config.get("DATA_RETENTION_DAYS", 90),
                    org_id=g.org_id,
                )
            ),
            "max_file_size_mb": round(
                current_app.config.get("MAX_FILE_SIZE_BYTES", 5242880) / (1024 * 1024), 1
            ),
            "allowed_origins": current_app.config.get("ALLOWED_ORIGINS", []),
            "extension": _extension_status(g.org_id),
        }
    ), 200


@health_bp.put("/settings")
@require_admin
def update_settings():
    """Update global monitoring toggle and/or data retention policy for THIS org."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object."}), 400

    changes = []
    if "monitoring_enabled" in data:
        val = bool(data["monitoring_enabled"])
        set_setting("monitoring_enabled", val, org_id=g.org_id)
        changes.append(f"monitoring_enabled={val}")

    if "data_retention_days" in data:
        try:
            days = int(data["data_retention_days"])
        except (TypeError, ValueError):
            return jsonify({"error": "'data_retention_days' must be an integer."}), 400
        if not (1 <= days <= 3650):
            return jsonify({"error": "'data_retention_days' must be between 1 and 3650."}), 400
        set_setting("data_retention_days", days, org_id=g.org_id)
        changes.append(f"data_retention_days={days}")

    if changes:
        log_audit_event(
            org_id=g.org_id,
            employee_code=g.current_user.employee_code,
            website="admin-dashboard",
            event_type="settings_updated",
            policy_decision="CONFIG",
            detection_reason=", ".join(changes),
            event_description=f"Administrator updated system settings: {', '.join(changes)}.",
            actor=g.current_user.employee_code,
        )
        db.session.commit()

    return jsonify(
        {
            "message": "Settings updated successfully.",
            "monitoring_enabled": bool(get_setting("monitoring_enabled", True, org_id=g.org_id)),
            "data_retention_days": int(get_setting("data_retention_days", 90, org_id=g.org_id)),
        }
    ), 200


@health_bp.post("/settings/rotate-key")
@require_admin
def rotate_extension_key():
    """Rotate this organization's Chrome Extension API key immediately."""
    new_key = generate_org_api_key()
    g.organization.extension_api_key = new_key

    log_audit_event(
        org_id=g.org_id,
        employee_code=g.current_user.employee_code,
        website="admin-dashboard",
        event_type="api_key_rotated",
        policy_decision="CONFIG",
        detection_reason="Organization extension API key rotated",
        event_description=(
            f"Administrator '{g.current_user.employee_code}' rotated the Chrome Extension API key "
            f"for '{g.organization.name}'."
        ),
        actor=g.current_user.employee_code,
    )
    db.session.commit()

    return jsonify(
        {
            "message": "Extension API key rotated. Re-download or update the key on employee PCs.",
            "extension_api_key": new_key,
        }
    ), 200


@health_bp.post("/settings/retention-cleanup")
@require_admin
def run_retention_cleanup():
    """Manually execute data retention cleanup ONLY for THIS organization."""
    retention_days = int(
        get_setting(
            "data_retention_days",
            current_app.config.get("DATA_RETENTION_DAYS", 90),
            org_id=g.org_id,
        )
    )
    result = purge_expired_records(retention_days, org_id=g.org_id)
    log_audit_event(
        org_id=g.org_id,
        employee_code=g.current_user.employee_code,
        website="admin-dashboard",
        event_type="retention_cleanup",
        policy_decision="MAINTENANCE",
        detection_reason=f"Retention window: {retention_days} days",
        event_description=(
            f"Purged {result['deleted_incidents']} expired incident(s) and "
            f"{result['deleted_audit_logs']} audit log(s)."
        ),
        actor=g.current_user.employee_code,
    )
    db.session.commit()
    return jsonify(result), 200


@health_bp.get("/extension/download")
@require_admin
def download_extension_zip():
    """
    Build and stream a pre-configured Chrome Extension `.zip` tailored to the
    logged-in administrator's organization (`extension_api_key` + backend URL).
    """
    if not EXTENSION_DIR.exists():
        return jsonify({"error": "Extension source directory not found on server."}), 404

    backend_url = (
        os.getenv("PUBLIC_BACKEND_URL", "").strip().rstrip("/")
        or os.getenv("RENDER_EXTERNAL_URL", "").strip().rstrip("/")
        or request.url_root.rstrip("/")
    )
    api_key = g.organization.extension_api_key

    from urllib.parse import urlparse

    parsed = urlparse(backend_url)
    host_origin = f"{parsed.scheme}://{parsed.netloc}/*" if parsed.netloc else ""

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_path in sorted(EXTENSION_DIR.rglob("*")):
            if not file_path.is_file():
                continue
            arcname = str(file_path.relative_to(EXTENSION_DIR))

            if arcname == "manifest.json":
                manifest = json.loads(file_path.read_text(encoding="utf-8"))
                hosts = list(manifest.get("host_permissions", []))
                if host_origin and host_origin not in hosts:
                    hosts.append(host_origin)
                manifest["host_permissions"] = hosts
                zf.writestr(arcname, json.dumps(manifest, indent=2) + "\n")
                continue

            if arcname in {"scripts/background.js", "popup/popup.js"}:
                text = file_path.read_text(encoding="utf-8")
                text = text.replace("http://127.0.0.1:5001", backend_url)
                text = text.replace("securedata-dev-extension-key-change-me", api_key)
                zf.writestr(arcname, text)
                continue

            if arcname == "popup/popup.html":
                text = file_path.read_text(encoding="utf-8")
                text = text.replace("http://127.0.0.1:5001", backend_url)
                zf.writestr(arcname, text)
                continue

            zf.write(file_path, arcname=arcname)

    zip_bytes = buffer.getvalue()
    filename = f"securedata-extension-{g.organization.slug}.zip"
    return Response(
        zip_bytes,
        mimetype="application/zip",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )
