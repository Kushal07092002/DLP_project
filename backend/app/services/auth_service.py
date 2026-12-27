"""
Authentication, Authorization & Tenant Resolution Service
---------------------------------------------------------
Implements:
  - Salted PBKDF2-SHA256 password hashing (600,000 iterations).
  - HMAC-signed stateless admin session tokens encoding `uid`, `code`, `role`, `org_id`.
  - Role-based access control decorator (`@require_admin`) setting `g.org_id`.
  - Per-organization extension API key authentication (`@require_extension_key`
    and `@require_extension_or_admin`) resolving `g.org_id` from the matched
    `Organization` record using constant-time comparison.
"""

from __future__ import annotations

import hmac
from functools import wraps
from typing import Any, Callable

from flask import current_app, g, jsonify, request
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from werkzeug.security import check_password_hash, generate_password_hash

from app.extensions import db
from app.models.employee import Employee
from app.models.organization import Organization


def hash_password(password: str) -> str:
    """Hash a plaintext password using salted PBKDF2-SHA256 (600,000 iterations)."""
    return generate_password_hash(password, method="pbkdf2:sha256:600000")


def verify_password(password_hash: str | None, password: str) -> bool:
    """Verify a plaintext password against a stored salted hash."""
    if not password_hash or not password:
        return False
    return check_password_hash(password_hash, password)


def _get_serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt="securedata-auth-token")


def generate_token(employee: Employee) -> str:
    """Issue a signed, expiring bearer token encoding user id, code, role, and org_id."""
    serializer = _get_serializer()
    return serializer.dumps(
        {
            "uid": employee.id,
            "code": employee.employee_code,
            "role": employee.role,
            "org_id": employee.organization_id,
        }
    )


def decode_token(token: str) -> dict[str, Any] | None:
    """Verify signature and expiration of a bearer token; return payload or None."""
    serializer = _get_serializer()
    max_age = int(current_app.config.get("TOKEN_MAX_AGE_SECONDS", 28800))
    try:
        data = serializer.loads(token, max_age=max_age)
        return data if isinstance(data, dict) else None
    except (BadSignature, SignatureExpired):
        return None


def _extract_bearer_token() -> str | None:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header[7:].strip()
        return token or None
    return None


def _resolve_extension_org() -> Organization | None:
    """
    Resolve the `Organization` owning the supplied `X-Extension-Key` header.
    Uses constant-time comparison to guard against timing side-channels.
    """
    provided = request.headers.get("X-Extension-Key", "").strip()
    if not provided:
        return None
    org = Organization.query.filter_by(extension_api_key=provided).first()
    if not org or not hmac.compare_digest(provided, org.extension_api_key):
        return None
    return org


def require_admin(fn: Callable) -> Callable:
    """Require a valid admin bearer token and bind tenant context (`g.org_id`)."""

    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        token = _extract_bearer_token()
        if not token:
            return jsonify({"error": "Authentication required."}), 401

        payload = decode_token(token)
        if not payload:
            return jsonify({"error": "Invalid or expired session token."}), 401

        if payload.get("role") != "admin":
            return jsonify({"error": "Administrator privileges required."}), 403

        user = db.session.get(Employee, payload.get("uid"))
        if not user or user.role != "admin" or not user.organization:
            return jsonify({"error": "Administrator account not found or unauthorized."}), 403

        g.current_user = user
        g.org_id = user.organization_id
        g.organization = user.organization
        return fn(*args, **kwargs)

    return wrapper


def require_extension_or_admin(fn: Callable) -> Callable:
    """
    Allow either:
      - Valid per-organization Chrome Extension API key (`X-Extension-Key`), OR
      - Valid Admin bearer token (`Authorization: Bearer ...`).
    Sets `g.org_id` and `g.organization` for strict tenant isolation.
    """

    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        ext_org = _resolve_extension_org()
        if ext_org is not None:
            g.org_id = ext_org.id
            g.organization = ext_org
            g.auth_source = "extension"
            return fn(*args, **kwargs)

        token = _extract_bearer_token()
        if token:
            payload = decode_token(token)
            if payload and payload.get("role") == "admin":
                user = db.session.get(Employee, payload.get("uid"))
                if user and user.organization:
                    g.current_user = user
                    g.org_id = user.organization_id
                    g.organization = user.organization
                    g.auth_source = "admin"
                    return fn(*args, **kwargs)

        return jsonify({"error": "Valid extension API key or admin token required."}), 401

    return wrapper


def require_extension_key(fn: Callable) -> Callable:
    """Require a valid per-organization Chrome Extension API key (`X-Extension-Key`)."""

    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        ext_org = _resolve_extension_org()
        if ext_org is None:
            return jsonify({"error": "Invalid extension API key."}), 401
        g.org_id = ext_org.id
        g.organization = ext_org
        return fn(*args, **kwargs)

    return wrapper
