"""
Cryptographic device verification (ECDSA P-256).

Browser side (static/js/device.js):
  1. crypto.subtle.generateKey ECDSA P-256, private key NON-extractable, kept in IndexedDB.
  2. The public key (SPKI, base64) is registered here.
  3. The server issues a fresh random challenge.
  4. The browser signs  SESSION-ARMOR-CHALLENGE-V1:<challenge_id>:<challenge>.
  5. The server verifies the signature with the stored public key.
  6. Only on success is the device marked verified and the session bound to it.

Limits (stated honestly): this proves that the request came from a browser that
holds the private key. It does not protect a browser or computer that is already
compromised (malware there can ask the browser to sign requests).
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from flask import current_app

from database import db_count, db_exec, db_one, get_db
from security import detection_engine
from security.security_utils import (b64_any_decode, challenge_message, clean_text, parse_ts, random_token,
                                     sha256_hex, ts, utcnow)


@dataclass
class DeviceResult:
    ok: bool
    code: str
    message: str
    device: object = None
    extra: dict | None = None


# ------------------------------------------------------------------- crypto core
def load_public_key(public_key_b64: str) -> ec.EllipticCurvePublicKey:
    """Parse an SPKI (DER, base64) key and require the P-256 curve."""
    der = b64_any_decode(public_key_b64)
    key = serialization.load_der_public_key(der)
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("Public key must be an ECDSA P-256 key.")
    return key


def verify_signature(public_key_b64: str, message: bytes, signature_b64: str) -> bool:
    """Verify a Web Crypto ECDSA signature (IEEE P1363: 32-byte r || 32-byte s)."""
    try:
        key = load_public_key(public_key_b64)
        raw = b64_any_decode(signature_b64)
        if len(raw) != 64:
            return False
        r, s = int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
        key.verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def fingerprint(public_key_b64: str) -> str:
    return sha256_hex(b64_any_decode(public_key_b64))


# --------------------------------------------------------------------- registration
def register_device(user_id: int, name: str, browser: str, public_key_b64: str, *, is_test: bool = False) -> DeviceResult:
    name = clean_text(name, 60)
    browser = clean_text(browser, 60) or "Unknown"
    if not name:
        return DeviceResult(False, "VALIDATION", "Device name is required.")
    if len(public_key_b64 or "") > 400:
        return DeviceResult(False, "VALIDATION", "Public key is too large.")
    try:
        load_public_key(public_key_b64)
        fp = fingerprint(public_key_b64)
    except Exception:
        return DeviceResult(False, "VALIDATION", "Public key is not a valid ECDSA P-256 key.")

    existing = db_one("SELECT * FROM devices WHERE key_fingerprint = ?", (fp,))
    if existing:
        if existing["user_id"] == user_id and existing["trust_status"] != "revoked":
            return DeviceResult(True, "EXISTS", "Device already registered.", existing)
        return DeviceResult(False, "VALIDATION", "This key cannot be registered.")
    if not is_test and db_count("SELECT COUNT(*) FROM devices WHERE user_id = ? AND is_test = 0",
                                (user_id,)) >= current_app.config["MAX_DEVICES_PER_USER"]:
        return DeviceResult(False, "LIMIT", "Device limit reached. Remove an old device first.")

    uid = "dev_" + random_token(9)
    device_id = db_exec(
        """INSERT INTO devices (device_uid, user_id, name, browser, public_key, key_fingerprint, registered_at, is_test)
           VALUES (?,?,?,?,?,?,?,?)""",
        (uid, user_id, name, browser, public_key_b64.strip(), fp, ts(), 1 if is_test else 0))
    device = db_one("SELECT * FROM devices WHERE id = ?", (device_id,))
    detection_engine.record_security_event(
        "DEVICE_REGISTERED", user_id=user_id, device_id=device_id,
        detail=f"{name} ({browser}), key {fp[:12]}", simulated=is_test, check_burst=False)
    return DeviceResult(True, "CREATED", "Device registered.", device)


# ------------------------------------------------------------------------ challenge
def issue_challenge(device, session_row) -> DeviceResult:
    if device["user_id"] != session_row["user_id"]:
        return DeviceResult(False, "DEVICE_MISMATCH", "Device belongs to another account.")
    if device["trust_status"] == "revoked":
        return DeviceResult(False, "DEVICE_REVOKED", "Device trust has been revoked.")
    # Opportunistic cleanup keeps the table small.
    db_exec("DELETE FROM verification_challenges WHERE expires_at < ?", (ts(utcnow() - timedelta(minutes=10)),))
    challenge_id, challenge = random_token(12), random_token(32)
    expires = ts(utcnow() + timedelta(seconds=current_app.config["CHALLENGE_TTL_SECONDS"]))
    db_exec(
        """INSERT INTO verification_challenges
           (challenge_id, challenge, device_id, user_id, session_id, created_at, expires_at)
           VALUES (?,?,?,?,?,?,?)""",
        (challenge_id, challenge, device["id"], session_row["user_id"], session_row["id"], ts(), expires))
    return DeviceResult(True, "ISSUED", "Challenge issued.", device,
                        {"challenge_id": challenge_id, "challenge": challenge, "expires_at": expires})


def verify_challenge(session_row, device, challenge_id: str, signature_b64: str) -> DeviceResult:
    """Check the signed challenge. On success the device is trusted and bound to the session."""
    simulated = bool(session_row["is_test"])

    def fail(code: str, detail: str) -> DeviceResult:
        detection_engine.record_security_event(
            code, user_id=session_row["user_id"], session_id=session_row["id"],
            device_id=device["id"], detail=detail, simulated=simulated)
        return DeviceResult(False, code, detection_engine.reason(code)["message"], device)

    if device["user_id"] != session_row["user_id"]:
        return fail("DEVICE_MISMATCH", "Device belongs to a different account")
    if device["trust_status"] == "revoked":
        return fail("DEVICE_REVOKED", "Verification attempted on a revoked device")

    row = db_one("SELECT * FROM verification_challenges WHERE challenge_id = ? AND device_id = ? AND session_id = ?",
                 (challenge_id or "", device["id"], session_row["id"]))
    if row is None:
        return fail("CHALLENGE_INVALID", "Challenge unknown for this device and session")
    if row["used_at"]:
        return fail("CHALLENGE_REUSED", "Challenge already consumed")
    if parse_ts(row["expires_at"]) <= utcnow():
        db_exec("UPDATE verification_challenges SET used_at = ? WHERE id = ?", (ts(), row["id"]))
        return fail("CHALLENGE_EXPIRED", "Challenge expired before it was answered")

    # Consume atomically: a challenge can be answered exactly once, even if the answer is wrong.
    db = get_db()
    cur = db.execute("UPDATE verification_challenges SET used_at = ? WHERE id = ? AND used_at IS NULL",
                     (ts(), row["id"]))
    db.commit()
    if cur.rowcount != 1:
        return fail("CHALLENGE_REUSED", "Challenge consumed concurrently")

    message = challenge_message(row["challenge_id"], row["challenge"])
    if not verify_signature(device["public_key"], message, signature_b64):
        attempts = device["failed_attempts"] + 1
        status = "failed" if attempts >= 3 else device["verification_status"]
        trust = "untrusted" if attempts >= 3 and device["trust_status"] != "revoked" else device["trust_status"]
        db_exec("UPDATE devices SET failed_attempts = ?, verification_status = ?, trust_status = ? WHERE id = ?",
                (attempts, status, trust, device["id"]))
        return fail("INVALID_DEVICE_PROOF", f"Challenge signature rejected (failed attempt {attempts})")

    now = ts()
    db_exec("""UPDATE devices SET verification_status = 'verified', trust_status = 'trusted', failed_attempts = 0,
               last_verified_at = ?, last_active_at = ? WHERE id = ?""", (now, now, device["id"]))
    db_exec("UPDATE sessions SET device_id = ? WHERE id = ?", (device["id"], session_row["id"]))
    detection_engine.record_security_event(
        "DEVICE_VERIFIED", user_id=session_row["user_id"], session_id=session_row["id"], device_id=device["id"],
        detail=f"{device['name']}: signature valid, session bound to device", simulated=simulated,
        check_burst=False)
    return DeviceResult(True, "VERIFIED", "Device verified and bound to this session.",
                        db_one("SELECT * FROM devices WHERE id = ?", (device["id"],)))
