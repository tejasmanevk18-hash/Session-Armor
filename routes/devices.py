"""Device management, device verification challenge flow and the protected signed endpoint."""
from flask import Blueprint, g, jsonify, render_template, request
from werkzeug.security import check_password_hash

from database import db_all, db_exec, db_one
from routes.helpers import api_error, is_admin, json_body, login_required, scope_user_id
from security import detection_engine, device_verification, replay_protection
from security.security_utils import clean_text, ts

bp = Blueprint("devices", __name__)


def _public(row) -> dict:
    return {
        "device_uid": row["device_uid"], "name": row["name"], "browser": row["browser"],
        "verification_status": row["verification_status"], "trust_status": row["trust_status"],
        "registered_at": row["registered_at"], "last_active_at": row["last_active_at"],
        "last_verified_at": row["last_verified_at"], "fingerprint": row["key_fingerprint"][:16],
    }


def _own_device(uid: str):
    # Real sessions only see real devices; lab (test) sessions only see the lab's throw-away devices.
    return db_one("SELECT * FROM devices WHERE device_uid = ? AND user_id = ? AND is_test = ?",
                  (uid, g.user["id"], g.session["is_test"]))


def _manageable_device(uid: str):
    """Owner, or an administrator, may revoke/remove a device."""
    row = db_one("SELECT * FROM devices WHERE device_uid = ? AND is_test = 0", (uid,))
    if row and (is_admin() or row["user_id"] == g.user["id"]):
        return row
    return None


@bp.get("/devices")
@login_required
def page():
    owner = scope_user_id()
    clause, args = ("AND d.user_id = ?", [owner]) if owner is not None else ("", [])
    rows = db_all(
        f"""SELECT d.*, u.username,
                   (SELECT COUNT(*) FROM sessions s WHERE s.device_id = d.id AND s.status = 'active'
                       AND s.expires_at > ?) AS bound_sessions
            FROM devices d JOIN users u ON u.id = d.user_id
            WHERE d.is_test = 0 {clause} ORDER BY d.registered_at DESC""", [ts(), *args])
    return render_template("devices.html", devices=rows, session_bound=g.session["device_id"] is not None,
                           bound_device_id=g.session["device_id"])


@bp.get("/api/devices")
@login_required
def list_devices():
    rows = db_all("SELECT * FROM devices WHERE user_id = ? AND is_test = 0 ORDER BY registered_at DESC", (g.user["id"],))
    bound = db_one("SELECT device_uid FROM devices WHERE id = ?", (g.session["device_id"],)) if g.session["device_id"] else None
    return jsonify(ok=True, devices=[_public(r) for r in rows], session_device=bound["device_uid"] if bound else None)


@bp.post("/api/devices/register")
@login_required
def register_device():
    body = json_body()
    # Step-up check: a stolen session cookie alone must not be able to enrol an attacker's key.
    password = body.get("password") or ""
    if not isinstance(password, str) or not check_password_hash(g.user["password_hash"], password):
        detection_engine.record_security_event(
            "REAUTH_FAILED", user_id=g.user["id"], session_id=g.session["id"],
            detail="Device registration refused: password confirmation failed",
            simulated=bool(g.session["is_test"]))
        return api_error("REAUTH_FAILED", "Password confirmation failed.", 403)
    result = device_verification.register_device(
        g.user["id"], str(body.get("name") or ""), str(body.get("browser") or ""), str(body.get("public_key") or ""))
    if not result.ok:
        return api_error(result.code, result.message, 400 if result.code == "VALIDATION" else 409)
    return jsonify(ok=True, created=result.code == "CREATED", message=result.message, device=_public(result.device)), 201 if result.code == "CREATED" else 200


@bp.post("/api/devices/<uid>/challenge")
@login_required
def challenge(uid: str):
    device = _own_device(uid)
    if device is None:
        return api_error("DEVICE_UNREGISTERED", "Device not found for this account.", 404)
    result = device_verification.issue_challenge(device, g.session)
    if not result.ok:
        return api_error(result.code, result.message, 403)
    return jsonify(ok=True, **result.extra)


@bp.post("/api/devices/<uid>/verify")
@login_required
def verify(uid: str):
    device = _own_device(uid)
    if device is None:
        return api_error("DEVICE_UNREGISTERED", "Device not found for this account.", 404)
    body = json_body()
    result = device_verification.verify_challenge(g.session, device, str(body.get("challenge_id") or ""),
                                                  str(body.get("signature") or ""))
    if not result.ok:
        return api_error(result.code, result.message, detection_engine.reason(result.code)["http"])
    return jsonify(ok=True, message=result.message, device=_public(result.device))


@bp.post("/api/devices/<uid>/rename")
@login_required
def rename(uid: str):
    device = _own_device(uid)
    if device is None:
        return api_error("NOT_FOUND", "Device not found.", 404)
    name = clean_text(json_body().get("name"), 60)
    if not name:
        return api_error("VALIDATION", "Device name is required.", 400)
    db_exec("UPDATE devices SET name = ? WHERE id = ?", (name, device["id"]))
    return jsonify(ok=True, message="Device renamed.", name=name)


@bp.post("/api/devices/<uid>/revoke")
@login_required
def revoke_trust(uid: str):
    device = _manageable_device(uid)
    if device is None:
        return api_error("NOT_FOUND", "Device not found.", 404)
    if device["trust_status"] == "revoked":
        return api_error("ALREADY_REVOKED", "Trust was already revoked.", 409)
    db_exec("UPDATE devices SET trust_status = 'revoked', verification_status = 'unverified' WHERE id = ?",
            (device["id"],))
    detection_engine.record_security_event("DEVICE_TRUST_REVOKED", user_id=device["user_id"], device_id=device["id"],
                                           detail=f"{device['name']} revoked by {g.user['username']}",
                                           check_burst=False)
    return jsonify(ok=True, message="Device trust revoked. Sessions bound to it can no longer use protected endpoints.")


@bp.delete("/api/devices/<uid>")
@login_required
def delete(uid: str):
    device = _manageable_device(uid)
    if device is None:
        return api_error("NOT_FOUND", "Device not found.", 404)
    db_exec("DELETE FROM devices WHERE id = ?", (device["id"],))
    detection_engine.record_security_event("DEVICE_REMOVED", user_id=device["user_id"],
                                           detail=f"{device['name']} removed by {g.user['username']}",
                                           check_burst=False)
    return jsonify(ok=True, message="Device removed.")


# ------------------------------------------------------------ protected signed endpoint
@bp.post("/api/secure/ping")
def secure_ping():
    """
    Example protected resource. Needs BOTH a valid session cookie AND a valid device
    signature with a fresh nonce. Exempt from CSRF tokens because the signature already
    binds method, path, body, nonce and time and cannot be produced by a third-party page.
    Rejection codes are returned to help the lab and Burp demos (hide them in production).
    """
    if g.user is None:
        failure = g.get("auth_failure")
        code = failure.code if failure else "AUTH_REQUIRED"
        spec = detection_engine.REASONS.get(code)
        return api_error(code, spec["message"] if spec else "Authentication required.", spec["http"] if spec else 401)
    verdict = replay_protection.verify_signed_request(g.session, request)
    if not verdict.ok:
        return api_error(verdict.code, verdict.message, verdict.http)
    return jsonify(ok=True, code="OK", message="Signed request verified.", user=g.user["username"],
                   device=verdict.device["name"], server_time=ts())
