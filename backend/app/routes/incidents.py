"""
Tenant-Scoped Incident Management Routes
----------------------------------------
Every query and mutation strictly enforces `Incident.organization_id == g.org_id`.
"""

from __future__ import annotations

from flask import Blueprint, g, jsonify, request
from sqlalchemy import asc, desc, or_

from app.extensions import db
from app.models.employee import Employee
from app.models.incident import Incident
from app.services.auth_service import require_admin, require_extension_or_admin
from app.services.incident_service import log_audit_event, record_scan_incident
from app.utils.sanitizers import normalize_domain, sanitize_filename, sanitize_for_log
from app.utils.validators import ALLOWED_ACTIONS, ALLOWED_EVENT_TYPES, ALLOWED_STATUSES

incidents_bp = Blueprint("incidents", __name__, url_prefix="/api/incidents")

SORT_COLUMNS = {
    "created_at": Incident.created_at,
    "risk_score": Incident.risk_score,
    "website": Incident.website,
    "action_taken": Incident.action_taken,
    "status": Incident.status,
    "incident_uid": Incident.incident_uid,
}


@incidents_bp.post("")
@require_extension_or_admin
def create_incident():
    """Record a client-side enforcement event inside the caller's organization."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object."}), 400

    website = normalize_domain(data.get("website", "")) or "unknown"
    employee_code = str(data.get("employee_code", "EMP-1001")).strip()[:64] or "EMP-1001"
    event_type = str(data.get("event_type", "form_submit")).strip().lower()
    if event_type not in ALLOWED_EVENT_TYPES:
        event_type = "form_submit"

    action_taken = str(data.get("action_taken", "WARN")).strip().upper()
    if action_taken not in ALLOWED_ACTIONS:
        return jsonify({"error": "action_taken must be ALLOW, WARN, or BLOCK."}), 400

    try:
        risk_score = max(0, min(100, int(data.get("risk_score", 0))))
    except (TypeError, ValueError):
        return jsonify({"error": "risk_score must be an integer between 0 and 100."}), 400

    severity = str(data.get("severity", "Medium")).strip().title()
    if severity not in {"Low", "Medium", "High", "Critical"}:
        severity = "Medium"

    det_type = sanitize_for_log(str(data.get("detection_type", "policy_event")))[:64]
    explanation = sanitize_for_log(str(data.get("explanation", "Client-side policy event recorded.")))[:500]

    file_name = sanitize_filename(data["file_name"]) if data.get("file_name") else None
    file_size = None
    if data.get("file_size") is not None:
        try:
            file_size = max(0, int(data["file_size"]))
        except (TypeError, ValueError):
            file_size = None

    detections = [
        {
            "detection_type": det_type,
            "label": det_type.replace("_", " ").title(),
            "match_count": 1,
            "severity": severity,
            "risk_weight": risk_score,
        }
    ]
    evaluation = {
        "action": action_taken,
        "risk_score": risk_score,
        "severity": severity,
        "website": website,
        "destination_status": "neutral",
        "breakdown": [{"factor": det_type.replace("_", " ").title(), "weight": risk_score}],
        "reasons": [explanation],
        "explanation": explanation,
    }

    actor = "ADMIN" if getattr(g, "auth_source", "") == "admin" else "EXTENSION"
    incident = record_scan_incident(
        org_id=g.org_id,
        employee_code=employee_code,
        website=website,
        event_type=event_type,
        detections=detections,
        evaluation=evaluation,
        file_name=file_name,
        file_size=file_size,
        actor=actor,
    )
    return jsonify({"incident": incident.to_dict(include_details=True)}), 201


@incidents_bp.get("")
@require_admin
def list_incidents():
    """Query incidents strictly belonging to the logged-in admin's organization."""
    query = Incident.query.join(Employee, Incident.employee_id == Employee.id).filter(
        Incident.organization_id == g.org_id
    )

    search = request.args.get("search", "").strip()
    if search:
        like = f"%{search}%"
        query = query.filter(
            or_(
                Incident.incident_uid.ilike(like),
                Incident.website.ilike(like),
                Incident.detection_type.ilike(like),
                Employee.employee_code.ilike(like),
            )
        )

    action = request.args.get("action", "").strip().upper()
    if action in ALLOWED_ACTIONS:
        query = query.filter(Incident.action_taken == action)

    severity = request.args.get("severity", "").strip().title()
    if severity in {"Low", "Medium", "High", "Critical"}:
        query = query.filter(Incident.severity == severity)

    status = request.args.get("status", "").strip()
    if status in ALLOWED_STATUSES:
        query = query.filter(Incident.status == status)

    det_type = request.args.get("detection_type", "").strip()
    if det_type:
        query = query.filter(Incident.detection_type.ilike(f"%{det_type}%"))

    sort_by = request.args.get("sort_by", "created_at").strip()
    sort_dir = request.args.get("sort_dir", "desc").strip().lower()
    col = SORT_COLUMNS.get(sort_by, Incident.created_at)
    query = query.order_by(asc(col) if sort_dir == "asc" else desc(col))

    try:
        page = max(1, int(request.args.get("page", 1)))
        per_page = max(1, min(100, int(request.args.get("per_page", 15))))
    except ValueError:
        return jsonify({"error": "Invalid pagination parameters."}), 400

    pagination = query.paginate(page=page, per_page=per_page, error_out=False)

    return jsonify(
        {
            "items": [item.to_dict(include_details=False) for item in pagination.items],
            "page": pagination.page,
            "per_page": pagination.per_page,
            "total": pagination.total,
            "pages": pagination.pages,
        }
    ), 200


@incidents_bp.get("/<int:incident_id>")
@require_admin
def get_incident(incident_id: int):
    """Return full incident metadata only if owned by `g.org_id`."""
    incident = Incident.query.filter_by(id=incident_id, organization_id=g.org_id).first()
    if not incident:
        return jsonify({"error": "Incident not found."}), 404
    return jsonify({"incident": incident.to_dict(include_details=True)}), 200


@incidents_bp.patch("/<int:incident_id>")
@require_admin
def update_incident_status(incident_id: int):
    """Update incident status only if owned by `g.org_id`."""
    incident = Incident.query.filter_by(id=incident_id, organization_id=g.org_id).first()
    if not incident:
        return jsonify({"error": "Incident not found."}), 404

    data = request.get_json(silent=True) or {}
    new_status = str(data.get("status", "")).strip()
    if new_status not in ALLOWED_STATUSES:
        return jsonify({"error": f"Status must be one of: {', '.join(sorted(ALLOWED_STATUSES))}."}), 400

    previous = incident.status
    incident.status = new_status

    log_audit_event(
        org_id=g.org_id,
        incident_id=incident.id,
        employee_code=g.current_user.employee_code,
        website=incident.website,
        event_type="incident_status_updated",
        policy_decision=new_status.upper(),
        detection_reason=f"Status transitioned from {previous} to {new_status}",
        event_description=f"Administrator updated {incident.incident_uid} status from {previous} to {new_status}.",
        actor=g.current_user.employee_code,
    )
    db.session.commit()
    return jsonify({"incident": incident.to_dict(include_details=True)}), 200
