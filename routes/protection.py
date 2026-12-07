"""Device Protection Connect: dashboard control API, extension pairing and the extension's own API."""
from flask import Blueprint, g, jsonify, render_template, request
from werkzeug.security import check_password_hash

from database import db_exec, db_one
from routes.helpers import api_error, json_body, login_required
from security import detection_engine, protection, replay_protection
from security.security_utils import clean_text

bp = Blueprint("protection", __name__)


# ------------------------------------------------------------------------ page
@bp.get("/protection")
@login_required
def page():
    return render_template("protection.html", status=protection.build_status(g.user, g.session))


# ------------------------------------------------- dashboard API (cookie session)
@bp.get("/api/protection/status")
@login_required
def status():
    return jsonify(ok=True, **protection.build_status(g.user, g.session))


def _signed_device_or_error():
    """Same gate as /api/secure/ping: valid session + verified bound device + signature + fresh nonce."""
    if g.user is None:
        failure = g.get("auth_failure")
        code = failure.code if failure else "AUTH_REQUIRED"
        spec = detection_engine.REASONS.get(code)
        return None, api_error(code, spec["message"] if spec else "Authentication required.",
                               spec["http"] if spec else 401)
    if g.session["is_test"]:
        return None, api_error("TEST_SESSION", "Protection cannot be connected from a simulation session.", 403)
    verdict = replay_protection.verify_signed_request(g.session, request)
    if not verdict.ok:
        return None, api_error(verdict.code, verdict.message, verdict.http)
    device = verdict.device
    if device["verification_status"] != "verified" or device["trust_status"] == "revoked":
        return None, api_error("DEVICE_NOT_VERIFIED", "This device is not verified.", 403)
    return device, None


# Under /api/secure/ so the signature (not a CSRF token) is the request-forgery defence, like /api/secure/ping.
@bp.post("/api/secure/protection/connect")
def connect():
    device, err = _signed_device_or_error()
    if err:
        return err
    result = protection.connect(g.session, device)
    return jsonify(ok=True, created=result["created"], message="Protection connected.",
                   **protection.build_status(g.user, g.session))


@bp.post("/api/secure/protection/heartbeat")
def heartbeat():
    device, err = _signed_device_or_error()
    if err:
        return err
    alive = protection.heartbeat(g.session, device)
    return jsonify(ok=True, connected=alive)


@bp.post("/api/protection/disconnect")
@login_required
def disconnect():
    # Disconnecting only lowers protection, so the cookie + CSRF token is enough (the user may have lost the key).
    device_id = g.session["device_id"]
    changed = protection.disconnect(g.user["id"], device_id, "user_request")
    return jsonify(ok=True, changed=changed, message="Protection disconnected." if changed else "Already disconnected.",
                   **protection.build_status(g.user, g.session))


@bp.post("/api/protection/pairing-code")
@login_required
def pairing_code():
    if g.session["is_test"]:
        return api_error("TEST_SESSION", "Not available in a simulation session.", 403)
    password = json_body().get("password") or ""
    if not isinstance(password, str) or not check_password_hash(g.user["password_hash"], password):
        detection_engine.record_security_event("REAUTH_FAILED", user_id=g.user["id"], session_id=g.session["id"],
                                               detail="Extension pairing refused: password confirmation failed")
        return api_error("REAUTH_FAILED", "Password confirmation failed.", 403)
    code, ttl = protection.create_pairing_code(g.user["id"])
    return jsonify(ok=True, code=code, expires_in=ttl,
                   message="Enter this one-time code in the Session Armor extension. It works once.")


@bp.post("/api/protection/extensions/<uid>/revoke")
@login_required
def revoke_extension(uid: str):
    if not protection.revoke_extension(g.user["id"], uid):
        return api_error("NOT_FOUND", "Extension not found.", 404)
    return jsonify(ok=True, message="Extension access revoked. Its token no longer works.")


# ------------------------------------------- extension API (bearer token, no cookies)
@bp.post("/api/ext/pair")
def ext_pair():
    body = json_body()
    result, err = protection.pair_extension(str(body.get("code") or ""), str(body.get("name") or ""),
                                            str(body.get("browser") or ""), str(body.get("version") or ""),
                                            body.get("public_key"), request.remote_addr)
    if err:
        status = {"RATE_LIMITED": 429, "TOO_MANY_EXTENSIONS": 409, "DEVICE_LIMIT": 409,
                  "DEVICE_KEY_INVALID": 400, "DEVICE_KEY_UNAVAILABLE": 409}.get(err, 403)
        msgs = {"RATE_LIMITED": "Too many attempts. Wait a few minutes.",
                "TOO_MANY_EXTENSIONS": "This account already has the maximum number of paired extensions.",
                "DEVICE_LIMIT": "This account already has the maximum number of registered devices.",
                "DEVICE_KEY_INVALID": "The extension did not provide a valid ECDSA P-256 device key.",
                "DEVICE_KEY_UNAVAILABLE": "This device key is already registered to another account or revoked.",
                "PAIR_INVALID": "Pairing code is invalid, already used or expired."}
        return api_error(err, msgs.get(err, "Pairing failed."), status)
    return jsonify(ok=True, **result)


def _ext_client():
    client, err = protection.authenticate_extension(request)
    if err:
        return None, api_error(err, "Extension credential is not valid." if err != "EXT_REVOKED"
                               else "This extension's access was revoked. Pair it again.", 401)
    return client, None


@bp.post("/api/ext/heartbeat")
def ext_heartbeat():
    client, err = _ext_client()
    if err:
        return err
    return jsonify(ok=True, **protection.extension_heartbeat(client, json_body()))


@bp.post("/api/ext/report")
def ext_report():
    client, err = _ext_client()
    if err:
        return err
    db_exec("UPDATE extension_clients SET last_seen_at = ? WHERE id = ?", (protection.ts(), client["id"]))
    payload, code, http = protection.ingest_report(client, json_body())
    if code:
        return api_error(code, {"PROTECTION_DISCONNECTED": "Protection is disconnected in Session Armor.",
                                "VALIDATION": "Report is malformed."}[code], http)
    return jsonify(ok=True, **payload)


@bp.post("/api/ext/unpair")
def ext_unpair():
    client, err = _ext_client()
    if err:
        return err
    protection.revoke_extension(client["user_id"], client["client_uid"])
    return jsonify(ok=True, message="Extension unpaired.")
