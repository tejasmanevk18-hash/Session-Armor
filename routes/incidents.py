"""Security Incident Center."""
from flask import Blueprint, g, jsonify, render_template, request

from database import db_all, db_exec, db_one
from routes.helpers import admin_required, api_error, is_admin, like, login_required, paginate, scope_user_id
from security import session_manager
from security.security_utils import mask_session_id, ts

bp = Blueprint("incidents", __name__)

_SELECT = """
    SELECT i.*, s.public_id AS session_public_id, s.status AS session_status, u.username
    FROM incidents i
    LEFT JOIN sessions s ON s.id = i.session_id
    LEFT JOIN users u ON u.id = i.user_id
"""
_COUNT = "SELECT COUNT(*) FROM incidents i LEFT JOIN sessions s ON s.id = i.session_id LEFT JOIN users u ON u.id = i.user_id"


def _scoped(incident_id: int):
    row = db_one(f"{_SELECT} WHERE i.id = ?", (incident_id,))
    if row is None:
        return None
    if not is_admin() and row["user_id"] != g.user["id"]:
        return None
    return row


@bp.get("/incidents")
@login_required
def page():
    severity = request.args.get("severity", "")
    status = request.args.get("status", "")
    q = (request.args.get("q") or "").strip()[:60]
    include_sim = request.args.get("sim", "1") != "0"
    where, args = ["1=1"], []
    owner = scope_user_id()
    if owner is not None:
        where.append("i.user_id = ?")
        args.append(owner)
    if severity in ("low", "medium", "high", "critical"):
        where.append("i.severity = ?")
        args.append(severity)
    if status in ("open", "reviewed"):
        where.append("i.status = ?")
        args.append(status)
    if not include_sim:
        where.append("i.is_simulated = 0")
    if q:
        where.append("(i.incident_type LIKE ? ESCAPE '\\' OR i.description LIKE ? ESCAPE '\\' "
                     "OR s.public_id LIKE ? ESCAPE '\\' OR u.username LIKE ? ESCAPE '\\')")
        args += [like(q)] * 4
    clause = " AND ".join(where)
    rows, page_info = paginate(f"{_COUNT} WHERE {clause}", f"{_SELECT} WHERE {clause} ORDER BY i.id DESC", args,
                               request.args.get("page", 1, type=int), 15)
    return render_template("incidents.html", incidents=rows, page=page_info, severity=severity, status=status, q=q,
                           include_sim=include_sim, admin=is_admin())


@bp.get("/api/incidents/<int:incident_id>")
@login_required
def details(incident_id: int):
    row = _scoped(incident_id)
    if row is None:
        return api_error("NOT_FOUND", "Incident not found.", 404)
    events = []
    if row["session_id"]:
        events = [dict(e) for e in db_all(
            """SELECT id, title, event_type, severity, outcome, ip_address, detail, created_at
               FROM security_events WHERE session_id = ? AND severity != 'info' ORDER BY id DESC LIMIT 12""",
            (row["session_id"],))]
    data = {k: row[k] for k in ("id", "incident_type", "severity", "description", "status", "occurrences",
                                "is_simulated", "created_at", "last_seen_at", "reviewed_at", "username",
                                "session_status", "session_id")}
    data["session_masked"] = mask_session_id(row["session_public_id"])
    data["can_revoke"] = bool(row["session_id"]) and row["session_status"] == "active" and is_admin()
    return jsonify(ok=True, incident=data, events=events)


@bp.post("/api/incidents/<int:incident_id>/review")
@admin_required
def review(incident_id: int):
    row = _scoped(incident_id)
    if row is None:
        return api_error("NOT_FOUND", "Incident not found.", 404)
    if row["status"] == "reviewed":
        return api_error("ALREADY_REVIEWED", "Incident was already reviewed.", 409)
    db_exec("UPDATE incidents SET status = 'reviewed', reviewed_at = ?, reviewed_by = ? WHERE id = ?",
            (ts(), g.user["id"], incident_id))
    return jsonify(ok=True, message="Incident marked as reviewed.")


@bp.post("/api/incidents/<int:incident_id>/revoke-session")
@admin_required
def revoke_session(incident_id: int):
    row = _scoped(incident_id)
    if row is None:
        return api_error("NOT_FOUND", "Incident not found.", 404)
    if not row["session_id"]:
        return api_error("NO_SESSION", "This incident has no related session.", 400)
    if not session_manager.revoke_session(row["session_id"], by_user_id=g.user["id"],
                                          reason=f"revoked from incident {row['id']}"):
        return api_error("ALREADY_INACTIVE", "The related session is already inactive.", 409)
    return jsonify(ok=True, message="Related session revoked.")
