"""
Tenant-Scoped Audit Log Routes
------------------------------
Strictly filters audit trail and CSV export by `AuditLog.organization_id == g.org_id`.
"""

from __future__ import annotations

import csv
import io
from datetime import datetime, timedelta

from flask import Blueprint, Response, g, jsonify, request
from sqlalchemy import desc, or_

from app.models.audit_log import AuditLog
from app.services.auth_service import require_admin

audit_bp = Blueprint("audit", __name__, url_prefix="/api/audit-logs")


def _apply_filters(query):
    """Apply tenant scope plus shared query filters for list and CSV export."""
    query = query.filter(AuditLog.organization_id == g.org_id)

    search = request.args.get("search", "").strip()
    if search:
        like = f"%{search}%"
        query = query.filter(
            or_(
                AuditLog.employee_code.ilike(like),
                AuditLog.website.ilike(like),
                AuditLog.event_type.ilike(like),
                AuditLog.detection_reason.ilike(like),
                AuditLog.event_description.ilike(like),
            )
        )

    decision = request.args.get("decision", "").strip().upper()
    if decision:
        query = query.filter(AuditLog.policy_decision == decision)

    start_date = request.args.get("start_date", "").strip()
    if start_date:
        try:
            start_dt = datetime.strptime(start_date, "%Y-%m-%d")
            query = query.filter(AuditLog.timestamp >= start_dt)
        except ValueError:
            pass

    end_date = request.args.get("end_date", "").strip()
    if end_date:
        try:
            end_dt = datetime.strptime(end_date, "%Y-%m-%d") + timedelta(days=1)
            query = query.filter(AuditLog.timestamp < end_dt)
        except ValueError:
            pass

    return query


@audit_bp.get("")
@require_admin
def list_audit_logs():
    """Return paginated audit log entries strictly for `g.org_id`."""
    query = _apply_filters(AuditLog.query).order_by(desc(AuditLog.timestamp))

    try:
        page = max(1, int(request.args.get("page", 1)))
        per_page = max(1, min(100, int(request.args.get("per_page", 20))))
    except ValueError:
        return jsonify({"error": "Invalid pagination parameters."}), 400

    pagination = query.paginate(page=page, per_page=per_page, error_out=False)
    return jsonify(
        {
            "items": [row.to_dict() for row in pagination.items],
            "page": pagination.page,
            "per_page": pagination.per_page,
            "total": pagination.total,
            "pages": pagination.pages,
        }
    ), 200


@audit_bp.get("/export")
@require_admin
def export_audit_logs_csv():
    """Export filtered audit logs for `g.org_id` as a formula-safe CSV file."""
    rows = _apply_filters(AuditLog.query).order_by(desc(AuditLog.timestamp)).limit(5000).all()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "ID",
            "Timestamp (UTC)",
            "Employee Code",
            "Website",
            "Event Type",
            "Policy Decision",
            "Detection Reason",
            "Description",
            "Actor",
        ]
    )
    for r in rows:
        def safe_cell(val: str) -> str:
            text = str(val or "")
            return f"'{text}" if text and text[0] in ("=", "+", "-", "@") else text

        writer.writerow(
            [
                r.id,
                r.timestamp.isoformat() + "Z",
                safe_cell(r.employee_code),
                safe_cell(r.website),
                safe_cell(r.event_type),
                safe_cell(r.policy_decision),
                safe_cell(r.detection_reason),
                safe_cell(r.event_description),
                safe_cell(r.actor),
            ]
        )

    csv_data = buf.getvalue()
    filename = f"securedata_audit_logs_{g.organization.slug}.csv"
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )
