"""
Tenant-Scoped Analytics Routes
------------------------------
Aggregations strictly filter by `Incident.organization_id == g.org_id`.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone

from flask import Blueprint, g, jsonify, request
from sqlalchemy import func

from app.extensions import db
from app.models.incident import Incident
from app.services.auth_service import require_admin
from app.services.incident_service import get_recent_incidents

analytics_bp = Blueprint("analytics", __name__, url_prefix="/api/analytics")


@analytics_bp.get("/overview")
@require_admin
def overview_metrics():
    """Compute real-time overview KPIs strictly for `g.org_id`."""
    try:
        days = max(1, min(90, int(request.args.get("days", 14))))
    except ValueError:
        days = 14

    base_filter = Incident.organization_id == g.org_id

    total_events = db.session.query(func.count(Incident.id)).filter(base_filter).scalar() or 0
    sensitive_detections = (
        db.session.query(func.count(Incident.id))
        .filter(base_filter, Incident.detection_type != "none")
        .scalar()
        or 0
    )
    allowed_count = (
        db.session.query(func.count(Incident.id))
        .filter(base_filter, Incident.action_taken == "ALLOW")
        .scalar()
        or 0
    )
    warn_count = (
        db.session.query(func.count(Incident.id))
        .filter(base_filter, Incident.action_taken == "WARN")
        .scalar()
        or 0
    )
    blocked_count = (
        db.session.query(func.count(Incident.id))
        .filter(base_filter, Incident.action_taken == "BLOCK")
        .scalar()
        or 0
    )
    high_risk_count = (
        db.session.query(func.count(Incident.id))
        .filter(base_filter, Incident.severity.in_(["High", "Critical"]))
        .scalar()
        or 0
    )

    severity_rows = (
        db.session.query(Incident.severity, func.count(Incident.id))
        .filter(base_filter)
        .group_by(Incident.severity)
        .all()
    )
    severity_map = {sev: int(cnt) for sev, cnt in severity_rows}
    risk_distribution = [
        {"severity": level, "count": severity_map.get(level, 0)}
        for level in ["Low", "Medium", "High", "Critical"]
    ]

    trend: list[dict] = []
    if total_events > 0:
        cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days - 1)
        rows = (
            db.session.query(Incident.created_at, Incident.action_taken)
            .filter(
                base_filter,
                Incident.created_at >= cutoff.replace(hour=0, minute=0, second=0, microsecond=0),
            )
            .all()
        )
        buckets: dict[str, dict[str, int]] = defaultdict(lambda: {"ALLOW": 0, "WARN": 0, "BLOCK": 0})
        for created_at, action in rows:
            day_key = created_at.strftime("%Y-%m-%d")
            if action in buckets[day_key]:
                buckets[day_key][action] += 1

        for offset in range(days - 1, -1, -1):
            day = (datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=offset)).strftime("%Y-%m-%d")
            counts = buckets.get(day, {"ALLOW": 0, "WARN": 0, "BLOCK": 0})
            trend.append(
                {
                    "date": day,
                    "allowed": counts["ALLOW"],
                    "warnings": counts["WARN"],
                    "blocked": counts["BLOCK"],
                    "total": counts["ALLOW"] + counts["WARN"] + counts["BLOCK"],
                }
            )

    return jsonify(
        {
            "summary": {
                "total_events": int(total_events),
                "sensitive_detections": int(sensitive_detections),
                "allowed_events": int(allowed_count),
                "warning_events": int(warn_count),
                "blocked_events": int(blocked_count),
                "high_risk_incidents": int(high_risk_count),
            },
            "risk_distribution": risk_distribution,
            "activity_trend": trend,
            "recent_incidents": get_recent_incidents(org_id=g.org_id, limit=8),
        }
    ), 200
