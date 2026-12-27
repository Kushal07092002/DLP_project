"""
Database Initialization & Tenant Seeding (Idempotent & Multi-Worker Safe)
-------------------------------------------------------------------------
Creates all SQLAlchemy tables and provides `seed_organization_defaults(org)`
so every newly created organization automatically receives baseline policies,
settings, leaving incident and audit tables empty.

Concurrency safety:
    When Gunicorn starts multiple workers simultaneously (`--workers 2`),
    both processes invoke `create_app()` -> `init_database(app)`. We serialize
    initialization with a POSIX advisory file lock (`fcntl.flock`) AND handle
    `IntegrityError` on commit/flush so multi-worker or multi-container boots
    never crash with `UNIQUE constraint failed`.
"""

from __future__ import annotations

import contextlib
import json
import sys
import tempfile
from pathlib import Path

from flask import Flask
from sqlalchemy.exc import IntegrityError

try:
    import fcntl
except ImportError:  # pragma: no cover (non-POSIX fallback)
    fcntl = None  # type: ignore[assignment]

from app.extensions import db
from app.models.employee import Employee
from app.models.organization import Organization
from app.models.policy import Policy, SystemSetting
from app.services.auth_service import hash_password
from app.services.detection_engine import (
    DEFAULT_CONFIDENTIAL_KEYWORDS,
    DEFAULT_DETECTION_SPECS,
)
from app.services.policy_engine import (
    DEFAULT_APPROVED_WEBSITES,
    DEFAULT_RESTRICTED_WEBSITES,
    DEFAULT_RISK_THRESHOLDS,
)


@contextlib.contextmanager
def _init_lock():
    """Serialize concurrent worker initialization on POSIX hosts."""
    if fcntl is None:
        yield
        return
    lock_path = Path(tempfile.gettempdir()) / "securedata_init_db.lock"
    with open(lock_path, "a+", encoding="utf-8") as lock_file:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def seed_organization_defaults(org: Organization, retention_days: int = 90) -> None:
    """
    Idempotently seed baseline detection rules, system settings, and a default
    employee attribution code for a specific organization.

    Note:
        Leaves incident and audit tables empty until real scans occur.
    """
    emp = Employee.query.filter_by(organization_id=org.id, employee_code="EMP-1001").first()
    if not emp:
        db.session.add(
            Employee(
                organization_id=org.id,
                employee_code="EMP-1001",
                name="Demo Employee",
                role="employee",
            )
        )

    for det_type, spec in DEFAULT_DETECTION_SPECS.items():
        existing = Policy.query.filter_by(
            organization_id=org.id, detection_type=det_type
        ).first()
        if not existing:
            db.session.add(
                Policy(
                    organization_id=org.id,
                    policy_name=f"{spec.label} Rule",
                    detection_type=spec.detection_type,
                    label=spec.label,
                    description=spec.description,
                    disclaimer=spec.disclaimer,
                    risk_weight=spec.default_weight,
                    threshold=1,
                    action=spec.default_action,
                    enabled=True,
                )
            )

    default_settings = {
        "risk_thresholds": DEFAULT_RISK_THRESHOLDS,
        "confidential_keywords": DEFAULT_CONFIDENTIAL_KEYWORDS,
        "approved_websites": DEFAULT_APPROVED_WEBSITES,
        "restricted_websites": DEFAULT_RESTRICTED_WEBSITES,
        "monitoring_enabled": True,
        "data_retention_days": retention_days,
        "extension_last_seen": None,
    }
    for key, value in default_settings.items():
        if not SystemSetting.query.filter_by(organization_id=org.id, key=key).first():
            db.session.add(
                SystemSetting(
                    organization_id=org.id,
                    key=key,
                    value_json=json.dumps(value),
                )
            )


def _seed_defaults_once(app: Flask) -> None:
    # 1. Seed default organization with configured EXTENSION_API_KEY
    default_org = Organization.query.filter_by(slug="default").first()
    if not default_org:
        default_org = Organization(
            name="Default Organization",
            slug="default",
            extension_api_key=app.config["EXTENSION_API_KEY"],
        )
        db.session.add(default_org)
        db.session.flush()

    # Remove retired credential_leak rule so existing DBs stay aligned with policy
    Policy.query.filter_by(detection_type="credential_leak").delete(synchronize_session=False)

    # 2. Backfill any newly added baseline rules/settings across ALL existing orgs
    retention_days = int(app.config.get("DATA_RETENTION_DAYS", 90))
    for org in Organization.query.all():
        seed_organization_defaults(org, retention_days=retention_days)

    # 3. Seed default administrator inside default organization
    admin_code = app.config["ADMIN_USERNAME"]
    admin = Employee.query.filter_by(
        organization_id=default_org.id, employee_code=admin_code
    ).first()
    if not admin:
        db.session.add(
            Employee(
                organization_id=default_org.id,
                employee_code=admin_code,
                name=app.config["ADMIN_NAME"],
                role="admin",
                password_hash=hash_password(app.config["ADMIN_DEFAULT_PASSWORD"]),
            )
        )

    db.session.commit()


def init_database(app: Flask) -> None:
    """Create tables and idempotently seed default org & admin (multi-worker safe)."""
    with app.app_context():
        db_uri = app.config.get("SQLALCHEMY_DATABASE_URI", "")
        if db_uri.startswith("sqlite:///") and ":memory:" not in db_uri:
            db_path = Path(db_uri.replace("sqlite:///", "", 1))
            db_path.parent.mkdir(parents=True, exist_ok=True)

        with _init_lock():
            db.create_all()
            try:
                _seed_defaults_once(app)
            except IntegrityError:
                # Another worker or container seeded concurrently; roll back cleanly
                db.session.rollback()


if __name__ == "__main__":
    backend_root = Path(__file__).resolve().parent.parent
    sys.path.insert(0, str(backend_root))
    from app import create_app

    flask_app = create_app()
    init_database(flask_app)
    print("Database initialized successfully.")
