"""
Device Protection Connect: protection sessions, browser-extension pairing and web-threat reports.

Truthfulness rules this module enforces
---------------------------------------
* A protection session is only created after the caller passed the SAME checks every other protected
  endpoint uses: valid server session + registered, verified, non-revoked device bound to that session +
  a valid ECDSA signature + a fresh nonce (security/replay_protection.py).
* "connected" is not a flag that stays true forever. It is kept alive by signed heartbeats from the
  dashboard and/or heartbeats from a paired, enabled browser extension. Without either, the session is
  closed as "heartbeat_lost" the next time anything looks at it.
* Nothing here pretends to be a VPN. The status report lists "device-wide VPN tunnel" as unavailable.

Secrets: pairing codes and extension bearer tokens are stored only as HMAC verifiers.
"""
from __future__ import annotations

import json
import re
import secrets
from datetime import timedelta

from flask import current_app

from database import db_all, db_count, db_exec, db_one, get_db, for_update
from security import detection_engine, web_risk
from security.security_utils import clean_text, keyed_hash, safe_equals, ts, utcnow

WEB_HEARTBEAT_TTL = 45          # seconds: dashboard heartbeats are sent every ~15 s
EXT_HEARTBEAT_TTL = 90          # seconds: extension heartbeats are sent every ~30 s
PAIRING_TTL_MINUTES = 10
MAX_ACTIVE_EXTENSIONS = 5
PAIR_FAIL_LIMIT = 8             # failed pairing attempts per IP per 10 minutes
DEDUPE_MINUTES = 10
CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O/1/I
TOKEN_PREFIX = "sat_"


def _secret() -> str:
    return current_app.config["SECRET_KEY"]


def _age(value: str | None) -> float | None:
    if not value:
        return None
    from security.security_utils import parse_ts
    return (utcnow() - parse_ts(value)).total_seconds()


# =============================================================== protection sessions
def _extension_alive_for(user_id: int, device_id: int | None = None) -> list:
    since = ts(utcnow() - timedelta(seconds=EXT_HEARTBEAT_TTL))
    sql = """SELECT c.* FROM extension_clients c JOIN devices d ON d.id = c.device_id AND d.user_id = c.user_id
             WHERE c.user_id = ? AND c.status = 'active' AND c.enabled = 1 AND c.last_seen_at >= ?
             AND d.is_test = 0 AND d.verification_status = 'verified' AND d.trust_status = 'trusted'"""
    args = [user_id, since]
    if device_id is not None:
        sql += " AND c.device_id = ?"
        args.append(device_id)
    return db_all(sql, args)


def _is_alive(row) -> bool:
    web_age = _age(row["last_heartbeat_at"])
    if web_age is not None and web_age <= WEB_HEARTBEAT_TTL:
        return True
    return bool(row["device_id"] and _extension_alive_for(row["user_id"], row["device_id"]))


def close_session(row, reason: str, *, event: str | None = None) -> None:
    db_exec("""UPDATE protection_sessions SET status='disconnected', disconnected_at=?, disconnect_reason=?
               WHERE id = ? AND status = 'connected'""", (ts(), reason, row["id"]))
    if event:
        detection_engine.record_security_event(event, user_id=row["user_id"], device_id=row["device_id"],
                                               detail=f"reason={reason}", check_burst=False)


def sweep(user_id: int) -> None:
    """Close this user's connected protection sessions that have lost their heartbeat."""
    for row in db_all("SELECT * FROM protection_sessions WHERE user_id = ? AND status = 'connected'", (user_id,)):
        if not _is_alive(row):
            close_session(row, "heartbeat_lost", event="PROTECTION_LOST")


def active_session(user_id: int, device_id: int | None = None):
    sweep(user_id)
    if device_id is None:
        return db_one("SELECT * FROM protection_sessions WHERE user_id = ? AND status='connected' ORDER BY id DESC",
                      (user_id,))
    return db_one("""SELECT * FROM protection_sessions WHERE user_id = ? AND device_id = ? AND status='connected'
                     ORDER BY id DESC""", (user_id, device_id))


def connect(session_row, device) -> dict:
    """Open (or refresh) the protection session for a device. Caller has already verified the signed request."""
    user_id = session_row["user_id"]
    existing = active_session(user_id, device["id"])
    now = ts()
    if existing:
        db_exec("""UPDATE protection_sessions SET last_heartbeat_at=?, heartbeat_count=heartbeat_count+1,
                   session_id=? WHERE id=?""", (now, session_row["id"], existing["id"]))
        return {"created": False, "id": existing["id"]}
    pid = db_exec("""INSERT INTO protection_sessions (user_id, device_id, session_id, status, connected_at,
                     last_heartbeat_at, heartbeat_count) VALUES (?,?,?,'connected',?,?,1)""",
                  (user_id, device["id"], session_row["id"], now, now))
    detection_engine.record_security_event("PROTECTION_CONNECTED", user_id=user_id, session_id=session_row["id"],
                                           device_id=device["id"], detail=f"device={device['name']}",
                                           check_burst=False)
    return {"created": True, "id": pid}


def heartbeat(session_row, device) -> bool:
    row = active_session(session_row["user_id"], device["id"])
    if not row:
        return False
    db_exec("""UPDATE protection_sessions SET last_heartbeat_at=?, heartbeat_count=heartbeat_count+1 WHERE id=?""",
            (ts(), row["id"]))
    return True


def disconnect(user_id: int, device_id: int | None, reason: str = "user_request") -> bool:
    rows = db_all("SELECT * FROM protection_sessions WHERE user_id = ? AND status='connected'"
                  + (" AND device_id = ?" if device_id else ""), (user_id, device_id) if device_id else (user_id,))
    for row in rows:
        close_session(row, reason, event="PROTECTION_DISCONNECTED")
    return bool(rows)


# =================================================================== status report
def _service(key, name, state, detail):
    return {"key": key, "name": name, "state": state, "detail": detail}


def build_status(user, session_row) -> dict:
    """Everything the Protection Control panel shows. Every field is derived from stored facts."""
    uid = user["id"]
    out: dict = {"server_time": ts(), "state": "unavailable", "reason": None, "device": None,
                 "connected_at": None, "last_connected_at": None, "last_disconnect_reason": None,
                 "uptime_seconds": None, "heartbeats": 0, "last_heartbeat_age": None}
    device = None
    if session_row["is_test"]:
        out["reason"] = "test_session"
    elif session_row["device_id"] is None:
        out["reason"] = "no_device"
    else:
        device = db_one("SELECT * FROM devices WHERE id = ?", (session_row["device_id"],))
        if device is None or device["trust_status"] == "revoked":
            out["reason"] = "device_revoked"
        elif device["verification_status"] != "verified":
            out["reason"] = "not_verified"
    if device is not None:
        out["device"] = {"uid": device["device_uid"], "name": device["name"], "browser": device["browser"],
                         "trust_status": device["trust_status"], "verification_status": device["verification_status"],
                         "fingerprint": device["key_fingerprint"][:16], "registered_at": device["registered_at"],
                         "last_verified_at": device["last_verified_at"]}

    active = active_session(uid, device["id"]) if device is not None else None
    last = db_one("SELECT * FROM protection_sessions WHERE user_id = ? ORDER BY id DESC", (uid,))
    if last:
        out["last_connected_at"] = last["connected_at"]
        out["last_disconnect_reason"] = last["disconnect_reason"] if last["status"] == "disconnected" else None
    if out["reason"] is None:
        out["state"] = "connected" if active else "disconnected"
    if active:
        out["connected_at"] = active["connected_at"]
        out["uptime_seconds"] = int(_age(active["connected_at"]) or 0)
        out["heartbeats"] = active["heartbeat_count"]
        out["last_heartbeat_age"] = int(_age(active["last_heartbeat_at"]) or 0)

    # ---- services: real state of every monitoring component --------------------------------------
    clients = db_all("SELECT * FROM extension_clients WHERE user_id = ? AND status='active'", (uid,))
    fresh = {c["id"] for c in _extension_alive_for(uid)}
    ext_online = [c for c in clients if c["id"] in fresh and device and c["device_id"] == device["id"]]
    ext_seen_recent = [c for c in clients if (_age(c["last_seen_at"]) or 1e9) <= EXT_HEARTBEAT_TTL]
    seen_ids = {c["id"] for c in ext_seen_recent}
    connected = out["state"] == "connected"
    if not clients:
        ext = _service("extension", "Browser extension", "not_paired",
                       "No extension is paired. Install it to monitor the sites you browse.")
    elif ext_online and connected:
        ext = _service("extension", "Browser extension", "active",
                       f"{len(ext_online)} extension(s) online and checking the sites you visit.")
    elif ext_seen_recent and not ext_online:
        ext = _service("extension", "Browser extension", "paused",
                       "Extension is online but is not protecting this verified device.")
    elif ext_online:
        ext = _service("extension", "Browser extension", "paused",
                       "Extension is online and paused until you start protection here.")
    else:
        ext = _service("extension", "Browser extension", "offline",
                       "Paired, but the extension has not contacted the server recently.")
    out["services"] = [
        _service("session_binding", "Session & device binding", "active" if connected else "inactive",
                 "Protected requests are verified against this device's key." if connected
                 else "Starts when protection is connected."),
        _service("replay", "Replay & forgery detection", "active" if connected else "inactive",
                 "One-time nonces and signature checks are enforced and logged." if connected
                 else "Starts when protection is connected."),
        _service("heartbeat", "Signed heartbeat", "active" if connected else "inactive",
                 (f"Last signed heartbeat {out['last_heartbeat_age']} s ago." if connected
                  else "No live connection.")),
        ext,
        _service("vpn", "Device-wide VPN tunnel", "unavailable",
                 "Not available: needs a native Android/desktop app and a VPN server. See docs/NATIVE_VPN_ASSESSMENT.md."),
    ]
    out["extensions"] = [{"uid": c["client_uid"], "name": c["name"], "browser": c["browser"], "version": c["version"],
                          "enabled": bool(c["enabled"]), "online": c["id"] in fresh or c["id"] in seen_ids,
                          "pages_checked": c["pages_checked"], "last_seen_at": c["last_seen_at"],
                          "created_at": c["created_at"]} for c in clients]

    # ---- activity ---------------------------------------------------------------------------------
    since = out["connected_at"] or ts(utcnow() - timedelta(hours=24))
    out["activity"] = {
        "window_start": since,
        "blocked_events": db_count("""SELECT COUNT(*) FROM security_events WHERE user_id = ? AND outcome='blocked'
                                      AND is_simulated = 0 AND created_at >= ?""", (uid, since)),
        "web_threats": db_count("SELECT COUNT(*) FROM web_threat_reports WHERE user_id = ? AND last_seen_at >= ?",
                                (uid, since)),
        "pages_checked_total": sum(c["pages_checked"] for c in clients),
    }
    day = ts(utcnow() - timedelta(hours=24))
    reasons: dict[str, int] = {}
    levels = {"suspicious": 0, "dangerous": 0}
    for r in db_all("SELECT level, reasons, occurrences FROM web_threat_reports WHERE user_id = ? AND last_seen_at >= ?",
                    (uid, day)):
        levels[r["level"]] += r["occurrences"]
        for code in json.loads(r["reasons"]):
            reasons[code] = reasons.get(code, 0) + 1
    out["threats_24h"] = {**levels, "top_reasons": [
        {"code": c, "text": web_risk.REASON_TEXT.get(c, c), "count": n}
        for c, n in sorted(reasons.items(), key=lambda kv: -kv[1])[:4]]}

    alerts = []
    for r in db_all("""SELECT * FROM web_threat_reports WHERE user_id = ? ORDER BY last_seen_at DESC LIMIT 8""", (uid,)):
        alerts.append({"kind": "web", "level": r["level"], "title": f"{r['level'].capitalize()} website: {r['host']}",
                       "detail": "; ".join(web_risk.REASON_TEXT.get(c, c) for c in json.loads(r["reasons"])[:2]),
                       "at": r["last_seen_at"], "count": r["occurrences"]})
    for e in db_all("""SELECT title, severity, detail, created_at FROM security_events WHERE user_id = ?
                       AND outcome='blocked' AND is_simulated = 0 ORDER BY id DESC LIMIT 6""", (uid,)):
        alerts.append({"kind": "session", "level": e["severity"], "title": e["title"], "detail": e["detail"] or "",
                       "at": e["created_at"], "count": 1})
    out["alerts"] = sorted(alerts, key=lambda a: a["at"], reverse=True)[:8]
    return out


# ============================================================== extension pairing
def create_pairing_code(user_id: int) -> tuple[str, int]:
    db_exec("DELETE FROM extension_pairings WHERE user_id = ? AND used_at IS NULL", (user_id,))
    db_exec("DELETE FROM extension_pairings WHERE expires_at < ?", (ts(utcnow() - timedelta(days=1)),))
    raw = "".join(secrets.choice(CODE_ALPHABET) for _ in range(8))
    db_exec("INSERT INTO extension_pairings (user_id, code_hash, created_at, expires_at) VALUES (?,?,?,?)",
            (user_id, keyed_hash(_secret(), "pair:" + raw), ts(), ts(utcnow() + timedelta(minutes=PAIRING_TTL_MINUTES))))
    return f"{raw[:4]}-{raw[4:]}", PAIRING_TTL_MINUTES * 60


def _normalise_code(code: str) -> str:
    return re.sub(r"[^A-Z0-9]", "", (code or "").upper())


def pair_extension(code: str, name: str, browser: str, version: str, public_key: str, ip: str | None):
    """Exchange a one-time pairing code for an extension token and an unverified device."""
    window = ts(utcnow() - timedelta(minutes=10))
    fails = db_count("""SELECT COUNT(*) FROM security_events WHERE event_type='EXTENSION_PAIR_FAILED'
                        AND ip_address = ? AND created_at >= ?""", (ip, window)) if ip else 0
    if fails >= PAIR_FAIL_LIMIT:
        return None, "RATE_LIMITED"
    raw = _normalise_code(code)
    row = db_one("SELECT * FROM extension_pairings WHERE code_hash = ?", (keyed_hash(_secret(), "pair:" + raw),)) if len(raw) == 8 else None
    if row is None or row["used_at"] or row["expires_at"] < ts():
        detection_engine.record_security_event("EXTENSION_PAIR_FAILED", ip=ip, detail="Invalid, used or expired code",
                                               check_burst=False)
        return None, "PAIR_INVALID"

    from security.device_verification import fingerprint, load_public_key
    try:
        if not isinstance(public_key, str) or len(public_key) > 400:
            raise ValueError("Invalid public key.")
        load_public_key(public_key)
        key_fingerprint = fingerprint(public_key)
    except (TypeError, ValueError):
        return None, "DEVICE_KEY_INVALID"

    db = get_db()
    db.execute("BEGIN IMMEDIATE")
    try:
        # Re-read after acquiring the write lock so a pairing code is claimed exactly once.
        row = db.execute(
            for_update("SELECT * FROM extension_pairings WHERE id = ?"),
            (row["id"],),
        ).fetchone()
        if row is None or row["used_at"] or row["expires_at"] < ts():
            db.rollback()
            return None, "PAIR_INVALID"
        device = db.execute("SELECT * FROM devices WHERE key_fingerprint = ?", (key_fingerprint,)).fetchone()
        if device and (device["user_id"] != row["user_id"] or device["is_test"] or device["trust_status"] == "revoked"):
            db.rollback()
            return None, "DEVICE_KEY_UNAVAILABLE"
        if not device and db.execute("SELECT COUNT(*) FROM devices WHERE user_id = ? AND is_test = 0",
                                     (row["user_id"],)).fetchone()[0] >= current_app.config["MAX_DEVICES_PER_USER"]:
            db.rollback()
            return None, "DEVICE_LIMIT"

        existing_client = db.execute("SELECT * FROM extension_clients WHERE user_id = ? AND device_id = ?",
                                     (row["user_id"], device["id"])).fetchone() if device else None
        active = db.execute("SELECT COUNT(*) FROM extension_clients WHERE user_id = ? AND status='active'",
                            (row["user_id"],)).fetchone()[0]
        if active >= MAX_ACTIVE_EXTENSIONS and not (existing_client and existing_client["status"] == "active"):
            db.rollback()
            return None, "TOO_MANY_EXTENSIONS"

        now = ts()
        db.execute("UPDATE extension_pairings SET used_at = ? WHERE id = ? AND used_at IS NULL",
                   (now, row["id"]))
        created_device = device is None
        if created_device:
            device_uid = "dev_" + secrets.token_urlsafe(9)
            device_cursor = db.execute(
                """INSERT INTO devices (device_uid, user_id, name, browser, public_key, key_fingerprint,
                   registered_at, is_test) VALUES (?,?,?,?,?,?,?,0) RETURNING id""",
                (device_uid, row["user_id"], clean_text(name, 60) or "Chrome extension",
                 clean_text(browser, 40) or "Chrome", public_key.strip(), key_fingerprint, now))
            if hasattr(device_cursor, "fetchone"):
                device_row = device_cursor.fetchone()
                if device_row is not None:
                    device_id = int(device_row["id"] if "id" in device_row else device_row[0])
                else:
                    device_id = 0
            else:
                device_id = 0
            device = db.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()

        token = TOKEN_PREFIX + secrets.token_urlsafe(32)
        client_uid = existing_client["client_uid"] if existing_client else "ext_" + secrets.token_urlsafe(9)
        client_values = (clean_text(name, 60) or "Chrome extension", clean_text(browser, 40) or "Chrome",
                         clean_text(version, 20), keyed_hash(_secret(), "ext:" + token), now, ip)
        if existing_client:
            db.execute("""UPDATE extension_clients SET name=?, browser=?, version=?, token_hash=?, status='active',
                       enabled=1, last_seen_at=?, revoked_at=NULL, paired_ip=? WHERE id=?""",
                       (*client_values, existing_client["id"]))
        else:
            db.execute("""INSERT INTO extension_clients (client_uid, user_id, device_id, name, browser, version, token_hash,
                       status, enabled, created_at, last_seen_at, paired_ip) VALUES (?,?,?,?,?,?,?, 'active', 1, ?, ?, ?)""",
                       (client_uid, row["user_id"], device["id"], *client_values[:3], client_values[3], now, now, ip))
        db.commit()
    except Exception:
        db.rollback()
        raise

    detection_engine.record_security_event("EXTENSION_PAIRED", user_id=row["user_id"], ip=ip,
                                           detail=f"{clean_text(name, 60)} ({client_uid})", check_burst=False)
    if created_device:
        detection_engine.record_security_event("DEVICE_REGISTERED", user_id=row["user_id"], device_id=device["id"],
                                               detail=f"{device['name']} ({device['browser']}), key {key_fingerprint[:12]}",
                                               check_burst=False)
    return {"token": token, "client_uid": client_uid, "device_uid": device["device_uid"]}, None


def authenticate_extension(request):
    """Bearer-token auth. Returns (client_row | None, error_code)."""
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer " + TOKEN_PREFIX) or len(header) > 200:
        detection_engine.record_security_event("EXTENSION_AUTH_FAILED", detail="Missing or malformed bearer token",
                                               check_burst=False)
        return None, "EXT_AUTH_REQUIRED"
    token = header[len("Bearer "):]
    row = db_one("SELECT * FROM extension_clients WHERE token_hash = ?", (keyed_hash(_secret(), "ext:" + token),))
    if row is None or not safe_equals(row["token_hash"], keyed_hash(_secret(), "ext:" + token)):
        detection_engine.record_security_event("EXTENSION_AUTH_FAILED", detail="Unknown token", check_burst=False)
        return None, "EXT_AUTH_INVALID"
    if row["status"] != "active":
        detection_engine.record_security_event("EXTENSION_AUTH_FAILED", user_id=row["user_id"],
                                               detail=f"Revoked extension {row['client_uid']} tried to connect",
                                               check_burst=False)
        return None, "EXT_REVOKED"
    return row, None


def revoke_extension(user_id: int, client_uid: str) -> bool:
    row = db_one("SELECT * FROM extension_clients WHERE client_uid = ? AND user_id = ? AND status='active'",
                 (client_uid, user_id))
    if not row:
        return False
    db_exec("UPDATE extension_clients SET status='revoked', revoked_at=? WHERE id=?", (ts(), row["id"]))
    detection_engine.record_security_event("EXTENSION_REVOKED", user_id=user_id, detail=f"{row['name']} ({client_uid})",
                                           check_burst=False)
    return True


def extension_heartbeat(client, body: dict) -> dict:
    delta = body.get("pages_checked_delta", 0)
    delta = delta if isinstance(delta, int) and not isinstance(delta, bool) and 0 <= delta <= 100000 else 0
    enabled = 1 if body.get("enabled", True) else 0
    db_exec("""UPDATE extension_clients SET last_seen_at=?, enabled=?, pages_checked=pages_checked+?, version=?
               WHERE id=?""", (ts(), enabled, delta, clean_text(str(body.get("version") or client["version"]), 20),
                               client["id"]))
    device = db_one("SELECT * FROM devices WHERE id = ? AND user_id = ? AND is_test = 0",
                    (client["device_id"], client["user_id"])) if client["device_id"] else None
    active = active_session(client["user_id"], device["id"]) if (
        device and device["verification_status"] == "verified" and device["trust_status"] == "trusted") else None
    return {"protection_connected": bool(active), "server_time": ts(), "heartbeat_interval": 30}


def ingest_report(client, body: dict):
    """Validate and store one flagged-site report. Returns (payload, error_code, http)."""
    device = db_one("SELECT * FROM devices WHERE id = ? AND user_id = ? AND is_test = 0",
                    (client["device_id"], client["user_id"])) if client["device_id"] else None
    if (device is None or device["verification_status"] != "verified" or device["trust_status"] != "trusted"
            or not active_session(client["user_id"], device["id"])):
        return None, "PROTECTION_DISCONNECTED", 409
    host = web_risk.normalize_host(str(body.get("host") or ""))
    scheme = str(body.get("scheme") or "")
    if not web_risk.HOST_RE.match(host) or scheme not in ("http", "https"):
        return None, "VALIDATION", 400
    raw = body.get("signals")
    sig_in = raw if isinstance(raw, dict) else {}
    signals = {k: bool(sig_in.get(k)) for k in ("has_password_field", "form_cross_origin", "has_userinfo")}
    verdict = web_risk.analyze(host, scheme, signals)      # the server's own verdict, not the client's
    if verdict["level"] == "safe":
        return {"level": "safe", "stored": False, "client_level": body.get("level")}, None, 200
    since = ts(utcnow() - timedelta(minutes=DEDUPE_MINUTES))
    dup = db_one("""SELECT id FROM web_threat_reports WHERE user_id = ? AND host = ? AND level = ? AND last_seen_at >= ?""",
                 (client["user_id"], host, verdict["level"], since))
    if dup:
        db_exec("UPDATE web_threat_reports SET occurrences = occurrences + 1, last_seen_at = ? WHERE id = ?",
                (ts(), dup["id"]))
        return {**verdict, "stored": True, "duplicate": True}, None, 200
    db_exec("""INSERT INTO web_threat_reports (user_id, client_id, host, scheme, level, score, reasons, occurrences,
               created_at, last_seen_at) VALUES (?,?,?,?,?,?,?,1,?,?)""",
            (client["user_id"], client["id"], host, scheme, verdict["level"], verdict["score"],
             json.dumps(verdict["reasons"]), ts(), ts()))
    detection_engine.record_security_event(
        "WEB_THREAT_DANGEROUS" if verdict["level"] == "dangerous" else "WEB_THREAT_SUSPICIOUS",
        user_id=client["user_id"], detail=f"{host}: {', '.join(verdict['reasons'])}", check_burst=False)
    return {**verdict, "stored": True, "duplicate": False}, None, 200
