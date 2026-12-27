"""
Organization Model (Multi-Tenant Isolation Boundary)
----------------------------------------------------
Each organization gets:
  - Its own isolated administrator(s) and employee attribution codes
  - Its own unique `extension_api_key` (used by Chrome Extensions on that org's PCs)
  - Its own isolated detection rules, thresholds, keywords, and domain policies
  - Its own isolated incidents and audit logs

Security invariant:
    Every tenant-scoped query MUST filter by `organization_id == g.org_id` so
    Organization A can never view, modify, or delete Organization B's data.
"""

from __future__ import annotations

import re
import secrets
from datetime import datetime, timezone
from typing import Any

from app.extensions import db


def utcnow() -> datetime:
    """Return timezone-naive UTC datetime compatible with SQLite & PostgreSQL."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def generate_org_api_key() -> str:
    """Generate a high-entropy unique Chrome Extension API key for an organization."""
    return f"sd_{secrets.token_urlsafe(24)}"


def slugify_org_name(name: str) -> str:
    """Convert an organization display name into a URL/filename-safe slug."""
    cleaned = re.sub(r"[^a-z0-9]+", "-", (name or "org").strip().lower()).strip("-")
    return cleaned[:48] or "org"


class Organization(db.Model):
    __tablename__ = "organizations"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    slug = db.Column(db.String(64), unique=True, nullable=False, index=True)
    extension_api_key = db.Column(db.String(128), unique=True, nullable=False, index=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    employees = db.relationship("Employee", back_populates="organization", lazy="dynamic")

    def to_dict(self, include_key: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "id": self.id,
            "name": self.name,
            "slug": self.slug,
            "created_at": self.created_at.isoformat() + "Z",
        }
        if include_key:
            payload["extension_api_key"] = self.extension_api_key
        return payload
