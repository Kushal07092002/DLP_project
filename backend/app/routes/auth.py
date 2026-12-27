"""
Authentication & Organization Provisioning Routes
-------------------------------------------------
- POST /api/auth/login          -> Verify credentials and return token + user + org
- GET  /api/auth/signup-config  -> Return whether public sign-up requires an invite code
- POST /api/auth/signup         -> Create a new isolated Organization + Admin account
- GET  /api/auth/me             -> Return authenticated admin profile + organization
"""

from __future__ import annotations

import hmac
import re
import secrets

from flask import Blueprint, current_app, g, jsonify, request
from sqlalchemy import func

from app.extensions import db
from app.models.employee import Employee
from app.models.organization import Organization, generate_org_api_key, slugify_org_name
from app.services.auth_service import (
    generate_token,
    hash_password,
    require_admin,
    verify_password,
)
from app.services.incident_service import log_audit_event
from migrations.init_db import seed_organization_defaults

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")

_USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _unique_org_slug(name: str) -> str:
    base = slugify_org_name(name)
    slug = base
    while Organization.query.filter_by(slug=slug).first() is not None:
        slug = f"{base}-{secrets.token_hex(2)}"
    return slug


@auth_bp.post("/login")
def login():
    """Authenticate an administrator and return a signed bearer token."""
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))

    if not username or not password:
        return jsonify({"error": "Username and password are required."}), 400

    user = Employee.query.filter(
        func.lower(Employee.employee_code) == username.lower(),
        Employee.role == "admin",
    ).first()
    if not user or not verify_password(user.password_hash, password):
        return jsonify({"error": "Invalid credentials."}), 401

    token = generate_token(user)
    return jsonify(
        {
            "token": token,
            "user": user.to_dict(),
            "organization": user.organization.to_dict(include_key=False) if user.organization else None,
        }
    ), 200


@auth_bp.get("/signup-config")
def signup_config():
    """Return whether public sign-up currently requires an invite code."""
    return jsonify(
        {
            "invite_required": bool(current_app.config.get("SIGNUP_INVITE_CODE", "")),
        }
    ), 200


@auth_bp.post("/signup")
def signup():
    """
    Register a new administrator AND provision a dedicated isolated Organization
    with its own unique `extension_api_key`, default policies, and settings.
    """
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object."}), 400

    expected_invite = current_app.config.get("SIGNUP_INVITE_CODE", "")
    if expected_invite:
        provided_invite = str(data.get("invite_code", "")).strip()
        if not provided_invite or not hmac.compare_digest(provided_invite, expected_invite):
            return jsonify({"error": "Valid invite code is required to create an account."}), 403

    username = str(data.get("username", "")).strip()
    name = str(data.get("name", "")).strip()
    password = str(data.get("password", ""))
    raw_org_name = str(data.get("organization_name", "")).strip()

    if len(username) < 3 or len(username) > 64 or not _USERNAME_RE.match(username):
        return jsonify(
            {
                "error": "Username must be 3–64 characters and use only letters, numbers, dots, underscores, or hyphens."
            }
        ), 400

    if len(name) < 2 or len(name) > 120:
        return jsonify({"error": "Full name must be between 2 and 120 characters."}), 400

    if raw_org_name and (len(raw_org_name) < 2 or len(raw_org_name) > 120):
        return jsonify({"error": "Organization name must be between 2 and 120 characters."}), 400

    if (
        len(password) < 8
        or len(password) > 128
        or not re.search(r"[A-Za-z]", password)
        or not re.search(r"\d", password)
    ):
        return jsonify(
            {
                "error": "Password must be 8–128 characters and include at least one letter and one number."
            }
        ), 400

    # Admin usernames remain globally unique so login needs only username + password
    existing = Employee.query.filter(
        func.lower(Employee.employee_code) == username.lower(),
        Employee.role == "admin",
    ).first()
    if existing:
        return jsonify({"error": "An account with this username already exists."}), 409

    org_name = raw_org_name or f"{name}'s Organization"
    org = Organization(
        name=org_name,
        slug=_unique_org_slug(org_name),
        extension_api_key=generate_org_api_key(),
    )
    db.session.add(org)
    db.session.flush()

    seed_organization_defaults(
        org, retention_days=int(current_app.config.get("DATA_RETENTION_DAYS", 90))
    )

    user = Employee(
        organization_id=org.id,
        employee_code=username,
        name=name,
        role="admin",
        password_hash=hash_password(password),
    )
    db.session.add(user)
    db.session.flush()

    log_audit_event(
        org_id=org.id,
        employee_code=username,
        website="admin-dashboard",
        event_type="admin_signup",
        policy_decision="INFO",
        detection_reason=f"Created isolated organization '{org.name}' and admin account",
        event_description=(
            f"Administrator '{username}' ({name}) registered isolated organization '{org.name}'."
        ),
        actor=username,
    )
    db.session.commit()

    token = generate_token(user)
    return jsonify(
        {
            "token": token,
            "user": user.to_dict(),
            "organization": org.to_dict(include_key=False),
        }
    ), 201


@auth_bp.get("/me")
@require_admin
def get_me():
    """Return the currently authenticated administrator's profile and org summary."""
    return jsonify(
        {
            "user": g.current_user.to_dict(),
            "organization": g.organization.to_dict(include_key=False),
        }
    ), 200
