"""Session Monitor, Session History and session revocation."""
from flask import Blueprint, g, jsonify, render_template, request

from database import db_all, db_one
from routes.helpers import api_error, is_admin, like, login_required, paginate, scope_user_id
from security import session_manager
from security.security_utils import ts

bp = Blueprint("sessions", __name__)

STATUS_FILTERS = {"active", "expired", "revoked", "all"}

_SELECT = """
    SELECT s.id, s.public_id, s.status, s.created_at, s.last_activity, s.expires_at, s.revoked_at,
           s.revoked_reason, s.ip_address, s.is_test, s.device_id,
           u.username, d.name AS device_name, d.trust_status AS device_trust
    FROM sessions s
    JOIN users u ON u.id = s.user_id
    LEFT JOIN devices d ON d.id = s.device_id
"""
_COUNT = "SELECT COUNT(*) FROM sessions s JOIN users u ON u.id = s.user_id LEFT JOIN devices d ON d.id = s.device_id"


def _filtered(default_status: str):
    """Build WHERE/args from the query string (status, q, lab)."""
    status = request.args.get("status", default_status)
    status = status if status in STATUS_FILTERS else default_status
    q = (request.args.get("q") or "").strip()[:60]
    include_lab = request.args.get("lab") == "1"
    now = ts()
    where, args = ["1=1"], []
    owner = scope_user_id()
    if owner is not None:
        where.append("s.user_id = ?")
        args.append(owner)
    if not include_lab:
        where.append("s.is_test = 0")
    if status == "active":
        where.append("s.status = 'active' AND s.expires_at > ?")
        args.append(now)
    elif status == "expired":
        where.append("(s.status = 'expired' OR (s.status = 'active' AND s.expires_at <= ?))")
        args.append(now)
    elif status == "revoked":
        where.append("s.status = 'revoked'")
    if q:
        where.append("(u.username LIKE ? ESCAPE '\\' OR d.name LIKE ? ESCAPE '\\' OR s.public_id LIKE ? ESCAPE '\\' "
                     "OR s.ip_address LIKE ? ESCAPE '\\')")
        args += [like(q)] * 4
    return " AND ".join(where), args, status, q, include_lab


def _decorate(rows):
    now = ts()
    out = []
    for r in rows:
        d = dict(r)
        d["effective_status"] = "expired" if d["status"] == "active" and d["expires_at"] <= now else d["status"]
        d["is_current"] = g.session is not None and d["id"] == g.session["id"]
        out.append(d)
    return out


@bp.get("/sessions")
@login_required
def monitor():
    where, args, status, q, lab = _filtered("active")
    rows, page = paginate(f"{_COUNT} WHERE {where}", f"{_SELECT} WHERE {where} ORDER BY s.last_activity DESC",
                          args, request.args.get("page", 1, type=int), 15)
    return render_template("session_monitor.html", sessions=_decorate(rows), page=page, status=status, q=q, lab=lab,
                           admin=is_admin())


@bp.get("/history")
@login_required
def history():
    where, args, status, q, lab = _filtered("all")
    rows, page = paginate(f"{_COUNT} WHERE {where}", f"{_SELECT} WHERE {where} ORDER BY s.id DESC",
                          args, request.args.get("page", 1, type=int), 15)
    la_where, la_args = ("WHERE user_id = ?", [scope_user_id()]) if scope_user_id() is not None else ("", [])
    logins = db_all(f"SELECT * FROM login_activity {la_where} ORDER BY id DESC LIMIT 15", la_args)
    return render_template("session_history.html", sessions=_decorate(rows), page=page, status=status, q=q, lab=lab,
                           logins=logins, tab=request.args.get("tab", "sessions"))


@bp.post("/api/sessions/<int:session_id>/revoke")
@login_required
def revoke(session_id: int):
    row = db_one("SELECT * FROM sessions WHERE id = ?", (session_id,))
    if row is None or (not is_admin() and row["user_id"] != g.user["id"]):
        return api_error("NOT_FOUND", "Session not found.", 404)
    if row["status"] != "active":
        return api_error("ALREADY_INACTIVE", "That session is already inactive.", 409)
    revoked_self = g.session is not None and row["id"] == g.session["id"]
    session_manager.revoke_session(row["id"], by_user_id=g.user["id"],
                                   reason="revoked by administrator" if is_admin() and row["user_id"] != g.user["id"]
                                   else "revoked by owner")
    return jsonify(ok=True, message="Session revoked. The cookie can no longer be used.", revoked_self=revoked_self)


@bp.post("/api/sessions/revoke-others")
@login_required
def revoke_others():
    count = session_manager.revoke_all_for_user(g.user["id"], except_session_id=g.session["id"],
                                                by_user_id=g.user["id"], reason="revoked by owner (all others)")
    return jsonify(ok=True, revoked=count, message=f"{count} other session(s) revoked.")
