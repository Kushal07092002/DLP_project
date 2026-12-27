"""
AuditLog Model (Tenant-Scoped)
------------------------------
Append-only operational trail scoped to an `Organization`.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from app.extensions import db


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    organization_id = db.Column(
        db.Integer, db.ForeignKey("organizations.id"), nullable=False, index=True
    )
    incident_id = db.Column(
        db.Integer, db.ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True
    )
    employee_code = db.Column(db.String(64), nullable=False, default="SYSTEM", index=True)
    website = db.Column(db.String(255), nullable=False, default="system")
    event_type = db.Column(db.String(48), nullable=False, default="system_event", index=True)
    policy_decision = db.Column(db.String(24), nullable=False, default="INFO", index=True)
    detection_reason = db.Column(db.Text, nullable=False, default="")
    event_description = db.Column(db.Text, nullable=False, default="")
    actor = db.Column(db.String(64), nullable=False, default="SYSTEM")
    timestamp = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)

    incident = db.relationship("Incident", back_populates="audit_logs")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "organization_id": self.organization_id,
            "incident_id": self.incident_id,
            "incident_uid": self.incident.incident_uid if self.incident else None,
            "employee_code": self.employee_code,
            "website": self.website,
            "event_type": self.event_type,
            "policy_decision": self.policy_decision,
            "detection_reason": self.detection_reason,
            "event_description": self.event_description,
            "actor": self.actor,
            "timestamp": self.timestamp.isoformat() + "Z",
        }
