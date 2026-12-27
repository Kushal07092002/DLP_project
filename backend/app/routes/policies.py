"""
Tenant-Scoped Security Policies & Detection Rules Routes
--------------------------------------------------------
Every read/write strictly enforces `organization_id == g.org_id`.
"""

from __future__ import annotations

from flask import Blueprint, g, jsonify, request

from app.extensions import db
from app.models.policy import Policy
from app.services.auth_service import require_admin
from app.services.incident_service import get_policy_config, log_audit_event, set_setting
from app.utils.validators import (
    ALLOWED_ACTIONS,
    ValidationError,
    validate_policy_config_payload,
)

policies_bp = Blueprint("policies", __name__, url_prefix="/api/policies")


@policies_bp.get("")
@require_admin
def list_policies():
    """Return detection rules belonging strictly to `g.org_id`."""
    rules = (
        Policy.query.filter_by(organization_id=g.org_id)
        .order_by(Policy.id.asc())
        .all()
    )
    return jsonify({"items": [r.to_dict() for r in rules]}), 200


@policies_bp.post("")
@require_admin
def create_policy():
    """Create a custom policy rule scoped to `g.org_id`."""
    data = request.get_json(silent=True) or {}
    det_type = str(data.get("detection_type", "")).strip().lower().replace(" ", "_")
    policy_name = str(data.get("policy_name", "")).strip()
    label = str(data.get("label", policy_name)).strip()

    if not det_type or not policy_name:
        return jsonify({"error": "'policy_name' and 'detection_type' are required."}), 400

    if Policy.query.filter_by(organization_id=g.org_id, detection_type=det_type).first():
        return jsonify({"error": f"A policy for detection_type '{det_type}' already exists."}), 409

    action = str(data.get("action", "WARN")).strip().upper()
    if action not in ALLOWED_ACTIONS:
        return jsonify({"error": "action must be ALLOW, WARN, or BLOCK."}), 400

    try:
        risk_weight = max(0, min(100, int(data.get("risk_weight", 15))))
        threshold = max(1, int(data.get("threshold", 1)))
    except (TypeError, ValueError):
        return jsonify({"error": "risk_weight and threshold must be integers."}), 400

    rule = Policy(
        organization_id=g.org_id,
        policy_name=policy_name[:120],
        detection_type=det_type[:64],
        label=label[:120],
        description=str(data.get("description", ""))[:500],
        disclaimer=str(data.get("disclaimer", ""))[:500],
        risk_weight=risk_weight,
        threshold=threshold,
        action=action,
        enabled=bool(data.get("enabled", True)),
    )
    db.session.add(rule)
    db.session.flush()

    log_audit_event(
        org_id=g.org_id,
        employee_code=g.current_user.employee_code,
        website="admin-dashboard",
        event_type="policy_created",
        policy_decision=rule.action,
        detection_reason=f"Created rule {rule.detection_type} (weight {rule.risk_weight})",
        event_description=f"Administrator created policy rule '{rule.policy_name}'.",
        actor=g.current_user.employee_code,
    )
    db.session.commit()
    return jsonify({"policy": rule.to_dict()}), 201


@policies_bp.put("/<int:policy_id>")
@require_admin
def update_policy(policy_id: int):
    """Update a detection rule only if owned by `g.org_id`."""
    rule = Policy.query.filter_by(id=policy_id, organization_id=g.org_id).first()
    if not rule:
        return jsonify({"error": "Policy rule not found."}), 404

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object."}), 400

    changes: list[str] = []

    if "enabled" in data:
        new_val = bool(data["enabled"])
        if new_val != rule.enabled:
            changes.append(f"enabled: {rule.enabled} -> {new_val}")
            rule.enabled = new_val

    if "action" in data:
        new_action = str(data["action"]).strip().upper()
        if new_action not in ALLOWED_ACTIONS:
            return jsonify({"error": "action must be ALLOW, WARN, or BLOCK."}), 400
        if new_action != rule.action:
            changes.append(f"action: {rule.action} -> {new_action}")
            rule.action = new_action

    if "risk_weight" in data:
        try:
            new_weight = int(data["risk_weight"])
        except (TypeError, ValueError):
            return jsonify({"error": "risk_weight must be an integer."}), 400
        if not (0 <= new_weight <= 100):
            return jsonify({"error": "risk_weight must be between 0 and 100."}), 400
        if new_weight != rule.risk_weight:
            changes.append(f"risk_weight: {rule.risk_weight} -> {new_weight}")
            rule.risk_weight = new_weight

    if "threshold" in data:
        try:
            new_threshold = int(data["threshold"])
        except (TypeError, ValueError):
            return jsonify({"error": "threshold must be an integer."}), 400
        if not (1 <= new_threshold <= 1000):
            return jsonify({"error": "threshold must be between 1 and 1000."}), 400
        if new_threshold != rule.threshold:
            changes.append(f"threshold: {rule.threshold} -> {new_threshold}")
            rule.threshold = new_threshold

    if "policy_name" in data and str(data["policy_name"]).strip():
        rule.policy_name = str(data["policy_name"]).strip()[:120]

    if changes:
        log_audit_event(
            org_id=g.org_id,
            employee_code=g.current_user.employee_code,
            website="admin-dashboard",
            event_type="policy_updated",
            policy_decision=rule.action,
            detection_reason="; ".join(changes),
            event_description=f"Administrator updated rule '{rule.label}' ({', '.join(changes)}).",
            actor=g.current_user.employee_code,
        )

    db.session.commit()
    return jsonify({"policy": rule.to_dict()}), 200


@policies_bp.get("/config")
@require_admin
def read_policy_config():
    """Return thresholds, confidential keywords, approved & restricted websites for `g.org_id`."""
    return jsonify(get_policy_config(org_id=g.org_id)), 200


@policies_bp.put("/config")
@require_admin
def update_policy_config():
    """Validate and save DLP policy configuration for `g.org_id`."""
    try:
        validated = validate_policy_config_payload(request.get_json(silent=True))
    except ValidationError as exc:
        return jsonify({"error": exc.message}), exc.status_code

    updated_keys: list[str] = []
    for key, val in validated.items():
        set_setting(key, val, org_id=g.org_id)
        updated_keys.append(key)

    if updated_keys:
        log_audit_event(
            org_id=g.org_id,
            employee_code=g.current_user.employee_code,
            website="admin-dashboard",
            event_type="policy_config_updated",
            policy_decision="CONFIG",
            detection_reason=f"Updated sections: {', '.join(updated_keys)}",
            event_description=f"Administrator saved DLP policy configuration ({', '.join(updated_keys)}).",
            actor=g.current_user.employee_code,
        )
        db.session.commit()

    return jsonify(
        {"message": "Policy configuration saved.", "config": get_policy_config(org_id=g.org_id)}
    ), 200
