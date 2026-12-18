"""Native Android account authentication and device pairing APIs."""
from __future__ import annotations

import re
import secrets
import base64
import json
from urllib.request import Request, urlopen
from datetime import timedelta

from flask import Blueprint, current_app, request
from flask import jsonify
from werkzeug.security import check_password_hash, generate_password_hash

from database import db_exec, db_one
from routes.helpers import api_error, json_body
from security.device_verification import fingerprint, load_public_key
from security.security_utils import clean_text, keyed_hash, ts, utcnow

bp = Blueprint("mobile", __name__, url_prefix="/api/mobile")

ACCESS_PREFIX = "sam_"
PAIRING_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def _secret() -> str:
    return current_app.config["SECRET_KEY"]


def _token_hash(purpose: str, token: str) -> str:
    return keyed_hash(_secret(), f"mobile:{purpose}:{token}")


def _bearer():
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer " + ACCESS_PREFIX):
        return None
    token = header[7:]
    if len(token) > 300:
        return None
    credential = db_one("SELECT * FROM mobile_credentials WHERE access_token_hash=? AND status='active'",
                        (_token_hash("access", token),))
    if not credential or not credential["expires_at"] or credential["expires_at"] <= ts():
        return None
    user = db_one("SELECT * FROM users WHERE id=? AND is_active=1", (credential["user_id"],))
    if not user:
        return None
    db_exec("UPDATE mobile_credentials SET last_seen_at=? WHERE id=?", (ts(), credential["id"]))
    return credential, user


@bp.post("/auth/login")
def login():
    body = json_body()
    identifier = clean_text(body.get("identifier"), 254)
    password = body.get("password") or ""
    if not identifier or not isinstance(password, str) or not password or len(password) > 256:
        return api_error("VALIDATION", "Identifier and password are required.", 400)
    user = db_one(
        "SELECT * FROM users WHERE LOWER(username)=LOWER(?) OR LOWER(email)=LOWER(?)",
        (identifier, identifier),
    )
    dummy = "$scrypt$"  # keep response timing non-authoritative; Werkzeug performs real hash only for a user
    valid = bool(user and check_password_hash(user["password_hash"], password))
    if not user or not valid or not user["is_active"]:
        return api_error("AUTH_FAILED", "Invalid credentials or account unavailable.", 401)

    access = ACCESS_PREFIX + secrets.token_urlsafe(32)
    refresh = "samr_" + secrets.token_urlsafe(32)
    credential_uid = "mcr_" + secrets.token_urlsafe(9)
    now = ts()
    expires = ts(utcnow() + timedelta(hours=current_app.config.get("MOBILE_ACCESS_TTL_HOURS", 24)))
    db_exec(
        """INSERT INTO mobile_credentials
           (credential_uid,user_id,device_id,access_token_hash,refresh_token_hash,status,created_at,expires_at,last_seen_at)
           VALUES (?,?,?,?,?, 'active',?,?,?)""",
        (credential_uid, user["id"], None, _token_hash("access", access), _token_hash("refresh", refresh),
         now, expires, now),
    )
    return jsonify(ok=True, access_token=access, refresh_token=refresh, expires_at=expires,
                   user={"id": user["id"], "username": user["username"], "display_name": user["display_name"]})


@bp.post("/auth/register")
def register():
    body = json_body()
    email = clean_text(body.get("email"), 254).lower()
    display_name = clean_text(body.get("display_name"), 60)
    password = body.get("password") or ""
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return api_error("VALIDATION", "A valid email address is required.", 400)
    if len(display_name) < 2 or not isinstance(password, str) or len(password) < 8:
        return api_error("VALIDATION", "Name and password do not meet policy.", 400)
    if db_one("SELECT 1 FROM users WHERE LOWER(email)=LOWER(?)", (email,)):
        return api_error("ACCOUNT_EXISTS", "An account with that email already exists.", 409)
    base = re.sub(r"[^A-Za-z0-9_.-]", "", email.split("@")[0])[:26] or "user"
    if len(base) < 3:
        base += "user"
    username, suffix = base, 1
    while db_one("SELECT 1 FROM users WHERE LOWER(username)=LOWER(?)", (username,)):
        suffix += 1
        username = f"{base}{suffix}"[:32]
    role = "admin" if db_one("SELECT COUNT(*) FROM users")[0] == 0 else "user"
    user_id = db_exec(
        "INSERT INTO users (username,email,display_name,password_hash,role,created_at) VALUES (?,?,?,?,?,?)",
        (username, email, display_name, generate_password_hash(password), role, ts()),
    )
    return jsonify(ok=True, message="Account created. Sign in to pair this Android device.",
                   username=username), 201


@bp.post("/pair/start")
def pair_start():
    auth = _bearer()
    if not auth:
        return api_error("AUTH_REQUIRED", "A valid mobile access credential is required.", 401)
    credential, user = auth
    raw = "".join(secrets.choice(PAIRING_ALPHABET) for _ in range(8))
    request_uid = "mpr_" + secrets.token_urlsafe(9)
    now = ts()
    db_exec(
        "INSERT INTO mobile_pairing_requests (request_uid,user_id,code_hash,created_at,expires_at) VALUES (?,?,?,?,?)",
        (request_uid, user["id"], keyed_hash(_secret(), "mobile-pair:" + raw), now,
         ts(utcnow() + timedelta(minutes=10))),
    )
    return jsonify(ok=True, code=f"{raw[:4]}-{raw[4:]}", request_uid=request_uid, expires_in=600)


@bp.post("/pair/complete")
def pair_complete():
    auth = _bearer()
    if not auth:
        return api_error("AUTH_REQUIRED", "A valid mobile access credential is required.", 401)
    credential, user = auth
    body = json_body()
    code = re.sub(r"[^A-Z0-9]", "", str(body.get("code") or "").upper())
    public_key = body.get("public_key")
    name = clean_text(body.get("name"), 60) or "Android device"
    if len(code) != 8 or not isinstance(public_key, str):
        return api_error("VALIDATION", "Pairing code and Android public key are required.", 400)
    try:
        load_public_key(public_key)
        key_fingerprint = fingerprint(public_key)
    except (TypeError, ValueError):
        return api_error("DEVICE_KEY_INVALID", "The Android public key is invalid.", 400)
    row = db_one("SELECT * FROM mobile_pairing_requests WHERE user_id=? AND code_hash=?",
                 (user["id"], keyed_hash(_secret(), "mobile-pair:" + code)))
    if not row or row["used_at"] or row["expires_at"] <= ts():
        return api_error("PAIR_INVALID", "Pairing code is invalid, used or expired.", 403)
    existing = db_one("SELECT * FROM devices WHERE key_fingerprint=?", (key_fingerprint,))
    if existing and (existing["user_id"] != user["id"] or existing["trust_status"] == "revoked"):
        return api_error("DEVICE_KEY_UNAVAILABLE", "This Android device key cannot be used.", 409)
    db_exec("UPDATE mobile_pairing_requests SET used_at=?, public_key=?, device_name=? WHERE id=?",
            (ts(), public_key, name, row["id"]))
    if existing:
        device_id = existing["id"]
        db_exec("UPDATE devices SET name=?, platform='android', device_type='android', last_connection_at=? WHERE id=?",
                (name, ts(), device_id))
    else:
        device_uid = "dev_" + secrets.token_urlsafe(9)
        device_id = db_exec(
            """INSERT INTO devices
               (device_uid,user_id,name,browser,public_key,key_fingerprint,registered_at,is_test,platform,device_type,last_connection_at)
               VALUES (?,?,?,?,?,?,?,0,'android','android',?)""",
            (device_uid, user["id"], name, "Android", public_key.strip(), key_fingerprint, ts(), ts()),
        )
    db_exec("UPDATE mobile_credentials SET device_id=?, last_seen_at=? WHERE id=?",
            (device_id, ts(), credential["id"]))
    return jsonify(ok=True, device_uid=db_one("SELECT device_uid FROM devices WHERE id=?", (device_id,))["device_uid"],
                   message="Android device paired.")


@bp.post("/devices/status")
def device_status():
    auth = _bearer()
    if not auth:
        return api_error("AUTH_REQUIRED", "A valid mobile access credential is required.", 401)
    credential, user = auth
    if not credential["device_id"]:
        return jsonify(ok=True, paired=False)
    device = db_one("SELECT * FROM devices WHERE id=? AND user_id=?", (credential["device_id"], user["id"]))
    session = db_one("SELECT * FROM mobile_protection_sessions WHERE user_id=? AND device_id=? ORDER BY id DESC",
                     (user["id"], credential["device_id"]))
    return jsonify(ok=True, paired=bool(device),
                   device={"uid": device["device_uid"], "name": device["name"], "platform": "android",
                           "verification_status": device["verification_status"],
                           "trust_status": device["trust_status"], "last_connection_at": device["last_connection_at"]}
                   if device else None,
                   protection={"status": session["status"] if session else "disconnected",
                               "tunnel_status": session["tunnel_status"] if session else "off"})


@bp.post("/tunnel/config")
def tunnel_config():
    auth = _bearer()
    if not auth:
        return api_error("AUTH_REQUIRED", "A valid mobile access credential is required.", 401)
    credential, user = auth
    body = json_body()
    peer_public_key = str(body.get("public_key") or "")
    try:
        decoded = base64.b64decode(peer_public_key, validate=True)
    except Exception:
        return api_error("VALIDATION", "A valid WireGuard public key is required.", 400)
    if len(decoded) != 32:
        return api_error("VALIDATION", "A valid WireGuard public key is required.", 400)
    endpoint = current_app.config.get("MOBILE_TUNNEL_ENDPOINT", "").strip()
    server_public_key = current_app.config.get("MOBILE_TUNNEL_PUBLIC_KEY", "").strip()
    if not endpoint or not server_public_key:
        return api_error("TUNNEL_NOT_CONFIGURED",
                         "The SessionArmor tunnel endpoint is not configured.", 503)
    if not credential["device_id"]:
        return api_error("DEVICE_NOT_PAIRED", "Pair the Android device before tunnel enrollment.", 409)
    device = db_one("SELECT * FROM devices WHERE id=? AND user_id=?", (credential["device_id"], user["id"]))
    if not device or device["trust_status"] == "revoked":
        return api_error("DEVICE_NOT_TRUSTED", "The Android device is not trusted.", 403)
    address_index = (int(device["id"]) % 240) + 10
    assigned = f"10.66.0.{address_index}/32"
    existing = db_one("SELECT id FROM mobile_tunnel_peers WHERE user_id=? AND device_id=?",
                      (user["id"], device["id"]))
    now = ts()
    if existing:
        db_exec("""UPDATE mobile_tunnel_peers SET public_key=?, endpoint=?, assigned_address=?, status='pending',
                   created_at=?, revoked_at=NULL WHERE id=?""",
                (peer_public_key, endpoint, assigned, now, existing["id"]))
    else:
        db_exec(
            """INSERT INTO mobile_tunnel_peers
               (user_id,device_id,public_key,endpoint,assigned_address,status,created_at)
               VALUES (?,?,?,?,?, 'pending', ?)""",
            (user["id"], device["id"], peer_public_key, endpoint, assigned, now),
        )
    control_url = current_app.config.get("MOBILE_TUNNEL_CONTROL_URL", "").strip()
    control_token = current_app.config.get("MOBILE_TUNNEL_CONTROL_TOKEN", "").strip()
    if control_url and control_token:
        try:
            request = Request(control_url.rstrip("/") + "/v1/peers",
                              data=json.dumps({"public_key": peer_public_key,
                                               "address": assigned}).encode("utf-8"),
                              headers={"Authorization": "Bearer " + control_token,
                                       "Content-Type": "application/json"},
                              method="POST")
            with urlopen(request, timeout=10) as response:
                if response.status not in (200, 201):
                    return api_error("TUNNEL_CONTROL_FAILED",
                                     "The tunnel control plane rejected the peer.", 502)
        except Exception:
            return api_error("TUNNEL_CONTROL_UNAVAILABLE",
                             "The tunnel control plane is unavailable.", 502)
    elif not control_url or not control_token:
        return api_error("TUNNEL_CONTROL_NOT_CONFIGURED",
                         "The tunnel control plane is not configured.", 503)
    allowed_ips = current_app.config.get("MOBILE_TUNNEL_ALLOWED_IPS", "0.0.0.0/0, ::/0")
    dns = current_app.config.get("MOBILE_TUNNEL_DNS", "1.1.1.1")
    return jsonify(ok=True, server_public_key=server_public_key, endpoint=endpoint,
                   assigned_address=assigned, dns=dns, allowed_ips=allowed_ips)


@bp.post("/incidents")
def incidents():
    auth = _bearer()
    if not auth:
        return api_error("AUTH_REQUIRED", "A valid mobile access credential is required.", 401)
    credential, user = auth
    body = json_body()
    incident_type = clean_text(body.get("incident_type"), 64)
    severity = clean_text(body.get("severity"), 16).lower()
    destination = clean_text(body.get("destination_host"), 255)
    if incident_type not in ("malicious_domain", "suspicious_destination", "vpn_disconnected"):
        return api_error("VALIDATION", "Unsupported incident type.", 400)
    if severity not in ("low", "medium", "high", "critical"):
        return api_error("VALIDATION", "Invalid severity.", 400)
    incident_uid = "min_" + secrets.token_urlsafe(9)
    db_exec(
        """INSERT INTO mobile_incidents
           (incident_uid,user_id,device_id,incident_type,severity,destination_host,detail,created_at)
           VALUES (?,?,?,?,?,?,?,?)""",
        (incident_uid, user["id"], credential["device_id"], incident_type, severity, destination or None,
         clean_text(body.get("detail"), 500), ts()),
    )
    return jsonify(ok=True, incident_uid=incident_uid)
