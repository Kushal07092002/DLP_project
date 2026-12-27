"""
Tenant-Scoped DLP Scanning Routes
---------------------------------
- POST /api/scan/text  -> Scan plain text using the caller's organization rules
- POST /api/scan/file  -> Validate, parse, and scan uploaded TXT/CSV/PDF/XLSX
"""

from __future__ import annotations

from flask import Blueprint, current_app, g, jsonify, request

from app.services.auth_service import require_extension_or_admin
from app.services.detection_engine import scan_text
from app.services.file_scanner import scan_file_bytes
from app.services.incident_service import (
    get_active_rules_by_type,
    get_policy_config,
    get_setting,
    record_scan_incident,
)
from app.services.policy_engine import evaluate_policy
from app.utils.sanitizers import normalize_domain
from app.utils.validators import ValidationError, validate_scan_text_payload

scan_bp = Blueprint("scan", __name__, url_prefix="/api/scan")


@scan_bp.post("/text")
@require_extension_or_admin
def scan_text_endpoint():
    """Evaluate text content against the caller organization's DLP policy."""
    try:
        payload = validate_scan_text_payload(request.get_json(silent=True))
    except ValidationError as exc:
        return jsonify({"error": exc.message}), exc.status_code

    if not bool(get_setting("monitoring_enabled", True, org_id=g.org_id)):
        return jsonify(
            {
                "action": "ALLOW",
                "risk_score": 0,
                "severity": "Low",
                "website": payload["website"],
                "destination_status": "neutral",
                "detections": [],
                "breakdown": [],
                "reasons": ["Global monitoring is currently disabled by administrator."],
                "explanation": "Monitoring paused — content inspection skipped.",
                "monitoring_enabled": False,
            }
        ), 200

    rules = get_active_rules_by_type(org_id=g.org_id)
    policy_config = get_policy_config(org_id=g.org_id)

    detections = scan_text(
        payload["text"],
        rules_by_type=rules,
        confidential_keywords=policy_config["confidential_keywords"],
    )
    evaluation = evaluate_policy(
        detections=detections,
        website=payload["website"],
        rules_by_type=rules,
        policy_config=policy_config,
    )

    incident_uid = None
    if payload["record_event"]:
        actor = "ADMIN" if getattr(g, "auth_source", "") == "admin" else "EXTENSION"
        incident = record_scan_incident(
            org_id=g.org_id,
            employee_code=payload["employee_code"],
            website=payload["website"],
            event_type=payload["event_type"],
            detections=detections,
            evaluation=evaluation,
            file_name=payload["file_name"],
            file_size=payload["file_size"],
            actor=actor,
        )
        incident_uid = incident.incident_uid

    return jsonify(
        {
            **evaluation,
            "detections": detections,
            "incident_uid": incident_uid,
            "monitoring_enabled": True,
        }
    ), 200


@scan_bp.post("/file")
@require_extension_or_admin
def scan_file_endpoint():
    """Validate and scan an uploaded TXT, CSV, PDF, or XLSX file."""
    uploaded = request.files.get("file")
    if not uploaded:
        return jsonify({"error": "No file attached under field name 'file'."}), 400

    website = normalize_domain(request.form.get("website", "")) or "unknown"
    employee_code = str(request.form.get("employee_code", "EMP-1001")).strip()[:64] or "EMP-1001"
    event_type = str(request.form.get("event_type", "file_upload")).strip().lower()
    if event_type not in {"file_upload", "manual_scan", "paste"}:
        event_type = "file_upload"

    if not bool(get_setting("monitoring_enabled", True, org_id=g.org_id)):
        return jsonify(
            {
                "action": "ALLOW",
                "risk_score": 0,
                "severity": "Low",
                "website": website,
                "detections": [],
                "breakdown": [],
                "explanation": "Monitoring paused — file inspection skipped.",
                "monitoring_enabled": False,
            }
        ), 200

    raw_bytes = uploaded.read()
    rules = get_active_rules_by_type(org_id=g.org_id)
    policy_config = get_policy_config(org_id=g.org_id)

    try:
        file_result = scan_file_bytes(
            raw_bytes=raw_bytes,
            filename=uploaded.filename,
            mimetype=uploaded.mimetype,
            max_size_bytes=int(current_app.config.get("MAX_FILE_SIZE_BYTES", 5 * 1024 * 1024)),
            rules_by_type=rules,
            confidential_keywords=policy_config["confidential_keywords"],
        )
    except ValidationError as exc:
        actor = "ADMIN" if getattr(g, "auth_source", "") == "admin" else "EXTENSION"
        eval_reject = {
            "action": "BLOCK",
            "risk_score": 50,
            "severity": "High",
            "website": website,
            "destination_status": "neutral",
            "breakdown": [{"factor": "File Validation Failure", "weight": 50}],
            "reasons": [exc.message],
            "explanation": f"File rejected during DLP validation: {exc.message}",
        }
        record_scan_incident(
            org_id=g.org_id,
            employee_code=employee_code,
            website=website,
            event_type=event_type,
            detections=[
                {
                    "detection_type": "invalid_file",
                    "label": "File Validation Failure",
                    "match_count": 1,
                    "severity": "High",
                    "risk_weight": 50,
                }
            ],
            evaluation=eval_reject,
            file_name=uploaded.filename,
            file_size=len(raw_bytes),
            actor=actor,
        )
        return jsonify({"error": exc.message}), exc.status_code

    detections = file_result["detections"]
    evaluation = evaluate_policy(
        detections=detections,
        website=website,
        rules_by_type=rules,
        policy_config=policy_config,
    )

    actor = "ADMIN" if getattr(g, "auth_source", "") == "admin" else "EXTENSION"
    incident = record_scan_incident(
        org_id=g.org_id,
        employee_code=employee_code,
        website=website,
        event_type=event_type,
        detections=detections,
        evaluation=evaluation,
        file_name=file_result["file_name"],
        file_size=file_result["file_size"],
        actor=actor,
    )

    return jsonify(
        {
            **evaluation,
            "detections": detections,
            "file": {
                "file_name": file_result["file_name"],
                "file_type": file_result["file_type"],
                "file_size": file_result["file_size"],
                "units_scanned": file_result["units_scanned"],
            },
            "incident_uid": incident.incident_uid,
            "monitoring_enabled": True,
        }
    ), 200
