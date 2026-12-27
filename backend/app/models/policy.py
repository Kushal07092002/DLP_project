"""
Policy & SystemSetting Models (Tenant-Scoped)
---------------------------------------------
- `Policy`: Configures each supported detection rule per organization.
- `SystemSetting`: Per-organization key/value JSON store for thresholds,
  confidential keywords, approved/restricted websites, retention days,
  monitoring toggle, and extension heartbeat.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from app.extensions import db


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Policy(db.Model):
    __tablename__ = "policies"
    __table_args__ = (
        db.UniqueConstraint("organization_id", "detection_type", name="uq_policy_org_type"),
    )

    id = db.Column(db.Integer, primary_key=True)
    organization_id = db.Column(
        db.Integer, db.ForeignKey("organizations.id"), nullable=False, index=True
    )
    policy_name = db.Column(db.String(120), nullable=False)
    detection_type = db.Column(db.String(64), nullable=False, index=True)
    label = db.Column(db.String(120), nullable=False)
    description = db.Column(db.Text, nullable=False, default="")
    disclaimer = db.Column(db.Text, nullable=False, default="")
    risk_weight = db.Column(db.Integer, nullable=False, default=10)
    threshold = db.Column(db.Integer, nullable=False, default=1)
    action = db.Column(db.String(16), nullable=False, default="WARN")
    enabled = db.Column(db.Boolean, nullable=False, default=True, index=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "organization_id": self.organization_id,
            "policy_name": self.policy_name,
            "detection_type": self.detection_type,
            "label": self.label,
            "description": self.description,
            "disclaimer": self.disclaimer,
            "risk_weight": self.risk_weight,
            "threshold": self.threshold,
            "action": self.action,
            "enabled": self.enabled,
            "created_at": self.created_at.isoformat() + "Z",
            "updated_at": self.updated_at.isoformat() + "Z",
        }


class SystemSetting(db.Model):
    __tablename__ = "system_settings"
    __table_args__ = (
        db.UniqueConstraint("organization_id", "key", name="uq_setting_org_key"),
    )

    id = db.Column(db.Integer, primary_key=True)
    organization_id = db.Column(
        db.Integer, db.ForeignKey("organizations.id"), nullable=False, index=True
    )
    key = db.Column(db.String(64), nullable=False, index=True)
    value_json = db.Column(db.Text, nullable=False, default="{}")
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    def get_value(self, default: Any = None) -> Any:
        try:
            return json.loads(self.value_json)
        except (TypeError, ValueError):
            return default

    def set_value(self, value: Any) -> None:
        self.value_json = json.dumps(value)
        self.updated_at = utcnow()
