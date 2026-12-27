"""
Tenant-Scoped Incident, Settings & Audit Service
------------------------------------------------
Every read/write in this module is explicitly scoped by `organization_id` so
no organization can ever inspect or mutate another organization's data.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from flask import g, has_request_context
from sqlalchemy import desc

from app.extensions import db
from app.models.audit_log import AuditLog
from app.models.employee import Employee
from app.models.incident import Incident
from app.models.policy import Policy, SystemSetting
from app.services.detection_engine import DEFAULT_CONFIDENTIAL_KEYWORDS
from app.services.policy_engine import (
    DEFAULT_APPROVED_WEBSITES,
    DEFAULT_RESTRICTED_WEBSITES,
    DEFAULT_RISK_THRESHOLDS,
)


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _resolve_org_id(org_id: int | None) -> int:
    if org_id is not None:
        return int(org_id)
    if has_request_context() and getattr(g, "org_id", None) is not None:
        return int(g.org_id)
    raise ValueError("organization_id is required for tenant-scoped operations.")


def get_setting(key: str, default: Any = None, org_id: int | None = None) -> Any:
    resolved_org = _resolve_org_id(org_id)
    row = SystemSetting.query.filter_by(organization_id=resolved_org, key=key).first()
    if not row:
        return default
    return row.get_value(default)


def set_setting(key: str, value: Any, org_id: int | None = None) -> SystemSetting:
    resolved_org = _resolve_org_id(org_id)
    row = SystemSetting.query.filter_by(organization_id=resolved_org, key=key).first()
    if not row:
        row = SystemSetting(organization_id=resolved_org, key=key)
        db.session.add(row)
    row.set_value(value)
    db.session.commit()
    return row


def get_active_rules_by_type(org_id: int | None = None) -> dict[str, dict[str, Any]]:
    """Return dictionary of all Policy rules for `org_id` keyed by `detection_type`."""
    resolved_org = _resolve_org_id(org_id)
    rules = Policy.query.filter_by(organization_id=resolved_org).all()
    return {
        rule.detection_type: {
            "enabled": rule.enabled,
            "risk_weight": rule.risk_weight,
            "action": rule.action,
            "threshold": rule.threshold,
            "label": rule.label,
        }
        for rule in rules
    }


def get_policy_config(org_id: int | None = None) -> dict[str, Any]:
    """Return merged active organization policy settings."""
    resolved_org = _resolve_org_id(org_id)
    return {
        "risk_thresholds": get_setting("risk_thresholds", dict(DEFAULT_RISK_THRESHOLDS), resolved_org),
        "confidential_keywords": get_setting(
            "confidential_keywords", list(DEFAULT_CONFIDENTIAL_KEYWORDS), resolved_org
        ),
        "approved_websites": get_setting(
            "approved_websites", list(DEFAULT_APPROVED_WEBSITES), resolved_org
        ),
        "restricted_websites": get_setting(
            "restricted_websites", list(DEFAULT_RESTRICTED_WEBSITES), resolved_org
        ),
    }


def get_or_create_employee(employee_code: str, org_id: int | None = None) -> Employee:
    """Lookup an employee inside `org_id` or create an attribution record."""
    resolved_org = _resolve_org_id(org_id)
    clean_code = (employee_code or "EMP-1001").strip()[:64] or "EMP-1001"
    emp = Employee.query.filter_by(
        organization_id=resolved_org, employee_code=clean_code
    ).first()
    if not emp:
        emp = Employee(
            organization_id=resolved_org,
            employee_code=clean_code,
            name=f"Employee {clean_code}",
            role="employee",
        )
        db.session.add(emp)
        db.session.flush()
    return emp


def _generate_incident_uid() -> str:
    """Create a readable, collision-safe incident identifier (e.g., INC-2026-A3F91C)."""
    year = utcnow().year
    return f"INC-{year}-{uuid.uuid4().hex[:6].upper()}"


def log_audit_event(
    *,
    org_id: int | None = None,
    incident_id: int | None = None,
    employee_code: str = "SYSTEM",
    website: str = "system",
    event_type: str = "system_event",
    policy_decision: str = "INFO",
    detection_reason: str = "",
    event_description: str = "",
    actor: str = "SYSTEM",
) -> AuditLog:
    """Append an operational entry scoped to `org_id` in the audit_logs table."""
    resolved_org = _resolve_org_id(org_id)
    entry = AuditLog(
        organization_id=resolved_org,
        incident_id=incident_id,
        employee_code=employee_code,
        website=website,
        event_type=event_type,
        policy_decision=policy_decision,
        detection_reason=detection_reason,
        event_description=event_description,
        actor=actor,
    )
    db.session.add(entry)
    return entry


def record_scan_incident(
    *,
    org_id: int | None = None,
    employee_code: str,
    website: str,
    event_type: str,
    detections: list[dict[str, Any]],
    evaluation: dict[str, Any],
    file_name: str | None = None,
    file_size: int | None = None,
    actor: str = "EXTENSION",
) -> Incident:
    """Persist a privacy-safe Incident and linked AuditLog scoped to `org_id`."""
    resolved_org = _resolve_org_id(org_id)
    employee = get_or_create_employee(employee_code, resolved_org)
    det_types = sorted({str(d.get("detection_type", "")) for d in detections if d.get("detection_type")})
    if evaluation.get("destination_status") == "restricted" and "restricted_domain" not in det_types:
        det_types.append("restricted_domain")

    primary_detection = ", ".join(det_types) if det_types else "none"
    total_matches = sum(int(d.get("match_count", 0)) for d in detections)

    safe_detections = [
        {
            "detection_type": d.get("detection_type"),
            "label": d.get("label"),
            "match_count": int(d.get("match_count", 0)),
            "severity": d.get("severity"),
            "risk_weight": int(d.get("risk_weight", 0)),
        }
        for d in detections
    ]

    initial_status = "Resolved" if evaluation["action"] == "ALLOW" and not det_types else "Open"

    incident = Incident(
        organization_id=resolved_org,
        incident_uid=_generate_incident_uid(),
        employee_id=employee.id,
        website=evaluation.get("website") or website or "unknown",
        event_type=event_type,
        detection_type=primary_detection[:120],
        detections_json=json.dumps(safe_detections),
        breakdown_json=json.dumps(evaluation.get("breakdown", [])),
        match_count=total_matches,
        risk_score=int(evaluation.get("risk_score", 0)),
        severity=str(evaluation.get("severity", "Low")),
        action_taken=str(evaluation.get("action", "ALLOW")),
        status=initial_status,
        explanation=str(evaluation.get("explanation", "")),
        file_name=file_name,
        file_size=file_size,
    )
    db.session.add(incident)
    db.session.flush()

    reason_text = "; ".join(evaluation.get("reasons", [])) or "No sensitive patterns detected."
    log_audit_event(
        org_id=resolved_org,
        incident_id=incident.id,
        employee_code=employee.employee_code,
        website=incident.website,
        event_type=event_type,
        policy_decision=incident.action_taken,
        detection_reason=reason_text,
        event_description=(
            f"Scanned {event_type}"
            + (f" ({file_name})" if file_name else "")
            + f" on {incident.website}: {incident.action_taken} (score {incident.risk_score}/100)."
        ),
        actor=actor,
    )
    db.session.commit()
    return incident


def purge_expired_records(retention_days: int, org_id: int | None = None) -> dict[str, int]:
    """Delete incidents and audit logs older than `retention_days` ONLY for `org_id`."""
    resolved_org = _resolve_org_id(org_id)
    days = max(1, int(retention_days))
    cutoff = utcnow() - timedelta(days=days)

    deleted_logs = AuditLog.query.filter(
        AuditLog.organization_id == resolved_org, AuditLog.timestamp < cutoff
    ).delete(synchronize_session=False)
    deleted_incidents = Incident.query.filter(
        Incident.organization_id == resolved_org, Incident.created_at < cutoff
    ).delete(synchronize_session=False)
    db.session.commit()
    return {
        "retention_days": days,
        "deleted_incidents": int(deleted_incidents),
        "deleted_audit_logs": int(deleted_logs),
    }


def get_recent_incidents(org_id: int | None = None, limit: int = 8) -> list[dict[str, Any]]:
    resolved_org = _resolve_org_id(org_id)
    rows = (
        Incident.query.filter_by(organization_id=resolved_org)
        .order_by(desc(Incident.created_at))
        .limit(limit)
        .all()
    )
    return [row.to_dict(include_details=False) for row in rows]
