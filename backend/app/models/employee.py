"""
Employee Model
--------------
Stores employee and administrator identities scoped to an `Organization`.
Passwords are stored exclusively as salted PBKDF2-SHA256 hashes via Werkzeug.
"""

from __future__ import annotations

from datetime import datetime, timezone

from app.extensions import db


def utcnow() -> datetime:
    """Return timezone-naive UTC datetime compatible with SQLite & PostgreSQL."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Employee(db.Model):
    __tablename__ = "employees"
    __table_args__ = (
        db.UniqueConstraint("organization_id", "employee_code", name="uq_emp_org_code"),
    )

    id = db.Column(db.Integer, primary_key=True)
    organization_id = db.Column(
        db.Integer, db.ForeignKey("organizations.id"), nullable=False, index=True
    )
    employee_code = db.Column(db.String(64), nullable=False, index=True)
    name = db.Column(db.String(120), nullable=False, default="Employee")
    role = db.Column(db.String(32), nullable=False, default="employee", index=True)
    password_hash = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    organization = db.relationship("Organization", back_populates="employees")
    incidents = db.relationship("Incident", back_populates="employee", lazy="dynamic")

    def to_dict(self) -> dict:
        """Serialize employee without ever exposing `password_hash`."""
        return {
            "id": self.id,
            "organization_id": self.organization_id,
            "organization_name": self.organization.name if self.organization else None,
            "employee_code": self.employee_code,
            "name": self.name,
            "role": self.role,
            "created_at": self.created_at.isoformat() + "Z",
        }
