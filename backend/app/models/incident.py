"""
Incident Model (Tenant-Scoped)
------------------------------
Stores metadata for every monitored DLP event scoped to an `Organization`.

Security invariant:
    NO raw text, passwords, credit card numbers, Aadhaar numbers, emails, or
    file contents are ever stored in this table.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from app.extensions import db


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Incident(db.Model):
    __tablename__ = "incidents"

    id = db.Column(db.Integer, primary_key=True)
    organization_id = db.Column(
        db.Integer, db.ForeignKey("organizations.id"), nullable=False, index=True
    )
    incident_uid = db.Column(db.String(32), unique=True, nullable=False, index=True)
    employee_id = db.Column(db.Integer, db.ForeignKey("employees.id"), nullable=False, index=True)
    website = db.Column(db.String(255), nullable=False, index=True)
    event_type = db.Column(db.String(32), nullable=False, default="form_submit")
    detection_type = db.Column(db.String(120), nullable=False, default="none", index=True)
    detections_json = db.Column(db.Text, nullable=False, default="[]")
    breakdown_json = db.Column(db.Text, nullable=False, default="[]")
    match_count = db.Column(db.Integer, nullable=False, default=0)
    risk_score = db.Column(db.Integer, nullable=False, default=0, index=True)
    severity = db.Column(db.String(16), nullable=False, default="Low", index=True)
    action_taken = db.Column(db.String(16), nullable=False, default="ALLOW", index=True)
    status = db.Column(db.String(24), nullable=False, default="Open", index=True)
    explanation = db.Column(db.Text, nullable=False, default="")
    file_name = db.Column(db.String(255), nullable=True)
    file_size = db.Column(db.Integer, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)

    employee = db.relationship("Employee", back_populates="incidents")
    audit_logs = db.relationship("AuditLog", back_populates="incident", lazy="dynamic")

    def to_dict(self, include_details: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "id": self.id,
            "organization_id": self.organization_id,
            "incident_uid": self.incident_uid,
            "employee_id": self.employee_id,
            "employee_code": self.employee.employee_code if self.employee else "UNKNOWN",
            "website": self.website,
            "event_type": self.event_type,
            "detection_type": self.detection_type,
            "match_count": self.match_count,
            "risk_score": self.risk_score,
            "severity": self.severity,
            "action_taken": self.action_taken,
            "status": self.status,
            "file_name": self.file_name,
            "file_size": self.file_size,
            "created_at": self.created_at.isoformat() + "Z",
        }
        if include_details:
            try:
                payload["detections"] = json.loads(self.detections_json or "[]")
            except ValueError:
                payload["detections"] = []
            try:
                payload["risk_breakdown"] = json.loads(self.breakdown_json or "[]")
            except ValueError:
                payload["risk_breakdown"] = []
            payload["explanation"] = self.explanation
        return payload
