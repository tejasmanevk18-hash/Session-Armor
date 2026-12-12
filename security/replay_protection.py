"""
Signed-request verification and replay protection.

Every protected request (/api/secure/*) must carry:

  X-SA-Device     registered device id (dev_...)
  X-SA-Timestamp  Unix seconds
  X-SA-Nonce      unique random value (16-64 URL-safe characters)
  X-SA-Signature  base64 ECDSA P-256 signature over canonical_request():
                  v1 \\n METHOD \\n PATH \\n TIMESTAMP \\n NONCE \\n SHA256(body)

Checks, in order (cheap first, signature before nonce so unsigned junk cannot burn nonces):
  device proof present -> device registered/owned/bound/not revoked -> timestamp window
  -> signature valid -> nonce never seen before (server-side table, UNIQUE constraint).
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from database import db_exec, db_one, get_db, get_setting, is_unique_violation
from security import detection_engine
from security.device_verification import verify_signature
from security.security_utils import NONCE_RE, canonical_request, ts, utcnow


@dataclass
class Verdict:
    ok: bool
    code: str
    message: str
    http: int = 200
    device: object = None


def purge_expired_nonces() -> int:
    db = get_db()
    cur = db.execute("DELETE FROM used_nonces WHERE expires_at < ?", (ts(),))
    db.commit()
    return cur.rowcount


def verify_signed_request(session_row, req) -> Verdict:
    """Validate the device proof of one request made with an already-authenticated session."""
    simulated = bool(session_row["is_test"])
    uid_ = req.headers.get("X-SA-Device", "").strip()
    nonce = req.headers.get("X-SA-Nonce", "").strip()
    stamp = req.headers.get("X-SA-Timestamp", "").strip()
    signature = req.headers.get("X-SA-Signature", "").strip()
    bound_device_id = session_row["device_id"]

    def reject(code: str, detail: str, device=None) -> Verdict:
        spec = detection_engine.reason(code)
        detection_engine.record_security_event(
            code, user_id=session_row["user_id"], session_id=session_row["id"],
            device_id=device["id"] if device else None, detail=detail, simulated=simulated)
        return Verdict(False, code, spec["message"], spec["http"], device)

    # 1. Is there any device proof at all?
    if not (uid_ or nonce or stamp or signature):
        if bound_device_id is None:
            return reject("DEVICE_NOT_BOUND", "No device proof and the session has no verified device")
        return reject("DEVICE_PROOF_MISSING", "Valid session cookie presented without a device signature")
    if not (uid_ and nonce and stamp and signature):
        return reject("REQUEST_MALFORMED", "Incomplete device-proof headers")

    # 2. Registered device, owned by the session user, bound to this session, not revoked.
    device = db_one("SELECT * FROM devices WHERE device_uid = ?", (uid_,))
    if device is None:
        return reject("DEVICE_UNREGISTERED", f"Device id {uid_[:20]} is not registered")
    if device["user_id"] != session_row["user_id"]:
        return reject("DEVICE_MISMATCH", "Device belongs to a different account", device)
    if device["trust_status"] == "revoked":
        return reject("DEVICE_REVOKED", "Device trust was revoked", device)
    if bound_device_id is None:
        return reject("DEVICE_NOT_BOUND", "Session has not completed device verification", device)
    if bound_device_id != device["id"]:
        return reject("DEVICE_MISMATCH", "Device is not the one bound to this session", device)

    # 3. Format and time window.
    if not NONCE_RE.match(nonce) or not stamp.isdigit() or len(stamp) > 12:
        return reject("REQUEST_MALFORMED", "Nonce or timestamp has an invalid format", device)
    window = get_setting("nonce_window_seconds")
    skew = int(utcnow().timestamp()) - int(stamp)
    if abs(skew) > window:
        return reject("REQUEST_EXPIRED", f"Timestamp skew {skew}s exceeds +/-{window}s", device)

    # 4. Cryptographic proof.
    message = canonical_request(req.method, req.path, stamp, nonce, req.get_data())
    if not verify_signature(device["public_key"], message, signature):
        return reject("INVALID_DEVICE_PROOF", "Request signature did not verify against the registered key", device)

    # 5. Replay check: the UNIQUE nonce column makes "first use wins" atomic.
    db_exec("DELETE FROM used_nonces WHERE expires_at < ?", (ts(),))
    try:
        db_exec(
            "INSERT INTO used_nonces (nonce, session_id, device_id, request_timestamp, seen_at, expires_at) VALUES (?,?,?,?,?,?)",
            (nonce, session_row["id"], device["id"], int(stamp), ts(),
             ts(utcnow() + timedelta(seconds=window * 2))))
    except Exception as exc:
        if not is_unique_violation(exc):
            raise
        get_db().rollback()
        return reject("REPLAY_DETECTED", f"Nonce {nonce[:10]}... was already used", device)

    db_exec("UPDATE devices SET last_active_at = ? WHERE id = ?", (ts(), device["id"]))
    detection_engine.record_security_event(
        "SIGNED_REQUEST_OK", user_id=session_row["user_id"], session_id=session_row["id"],
        device_id=device["id"], detail=f"{req.method} {req.path}", simulated=simulated, check_burst=False)
    return Verdict(True, "OK", "Signed request verified.", 200, device)
