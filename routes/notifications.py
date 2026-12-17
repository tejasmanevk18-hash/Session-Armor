"""Authenticated Firebase Installation ID registration and the root-scope messaging worker."""
import re

from flask import Blueprint, current_app, g, jsonify, make_response, render_template, request

from database import db_exec, get_db, is_mysql
from routes.helpers import api_error, json_body, login_required
from security import notifications
from security.security_utils import ts

bp = Blueprint("notifications", __name__)
_FID_RE = re.compile(r"^[A-Za-z0-9_-]{10,128}$")


@bp.get("/api/notifications/config")
def client_config():
    if not notifications.is_configured():
        return jsonify(enabled=False)
    return jsonify(
        enabled=True,
        firebase=notifications.public_web_config(),
        vapid_key=current_app.config["FIREBASE_VAPID_KEY"],
    )


@bp.post("/api/notifications/installation")
@login_required
def register_installation():
    fid = json_body().get("fid")
    if not isinstance(fid, str) or not _FID_RE.fullmatch(fid):
        return api_error("VALIDATION", "Firebase Installation ID is invalid.", 400)

    db = get_db()
    db.execute("BEGIN IMMEDIATE")
    existing = db.execute("SELECT user_id FROM fcm_installations WHERE fid = ?", (fid,)).fetchone()
    if existing is not None and existing["user_id"] != g.user["id"]:
        db.rollback()
        return api_error("FID_OWNERSHIP", "This installation is already associated with another account.", 409)
    now = ts()
    if is_mysql():
        db.execute(
            """INSERT INTO fcm_installations (fid, user_id, session_id, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?)
               ON DUPLICATE KEY UPDATE
               session_id=VALUES(session_id), updated_at=VALUES(updated_at)""",
            (fid, g.user["id"], g.session["id"], now, now),
        )
    else:
        db.execute(
            """INSERT INTO fcm_installations (fid, user_id, session_id, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?)
               ON CONFLICT(fid) DO UPDATE SET
               session_id=excluded.session_id, updated_at=excluded.updated_at""",
            (fid, g.user["id"], g.session["id"], now, now),
        )
    db.commit()
    return jsonify(ok=True, message="Notification device registered.")


@bp.delete("/api/notifications/installation")
@login_required
def unregister_installation():
    fid = json_body().get("fid")
    if not isinstance(fid, str) or not _FID_RE.fullmatch(fid):
        return api_error("VALIDATION", "Firebase Installation ID is invalid.", 400)
    db_exec(
        "DELETE FROM fcm_installations WHERE fid = ? AND user_id = ?",
        (fid, g.user["id"]),
    )
    return jsonify(ok=True, message="Notification device removed.")


@bp.get("/firebase-messaging-sw.js")
def service_worker():
    if not notifications.is_configured():
        return "", 404
    response = make_response(render_template(
        "firebase-messaging-sw.js",
        firebase_config=notifications.public_web_config(),
    ))
    response.headers["Content-Type"] = "application/javascript; charset=utf-8"
    response.headers["Service-Worker-Allowed"] = "/"
    response.headers["Cache-Control"] = "no-cache"
    return response
