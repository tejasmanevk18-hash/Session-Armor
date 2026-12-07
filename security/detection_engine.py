"""
Detection engine: turns security-relevant happenings into events and incidents.

Every rejection reason has a code with a severity, an HTTP status and an
optional incident type. Callers (session manager, replay protection, device
verification, routes) only pass a code; policy lives here in one table.

Honest scope note: IP address and User-Agent are NOT treated as proof of device
identity. They are logged as advisory context only. Real device identity comes
from the ECDSA proof in device_verification.py.
"""
from __future__ import annotations

from datetime import timedelta

from flask import has_request_context, request

from database import db_count, db_exec, db_one, get_setting
from security.security_utils import ts, utcnow

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# code -> policy. incident=None means "event only, no incident".
REASONS: dict[str, dict] = {
    # ---- session validity ---------------------------------------------------
    "SESSION_MALFORMED": dict(title="Malformed session credential", severity="low", outcome="blocked",
                              incident=None, http=401, message="Session credential is malformed."),
    "SESSION_UNKNOWN": dict(title="Unknown session identifier", severity="low", outcome="blocked",
                            incident=None, http=401, message="Session is not recognised."),
    "SESSION_SECRET_MISMATCH": dict(title="Forged or tampered session cookie", severity="high", outcome="blocked",
                                    incident="Forged session cookie", http=401,
                                    message="Session credential failed verification."),
    "SESSION_EXPIRED": dict(title="Expired session presented", severity="low", outcome="blocked",
                            incident=None, http=401, message="Session has expired."),
    "SESSION_IDLE_TIMEOUT": dict(title="Idle-timed-out session presented", severity="low", outcome="blocked",
                                 incident=None, http=401, message="Session expired after inactivity."),
    "SESSION_REVOKED_REUSE": dict(title="Revoked session reused", severity="high", outcome="blocked",
                                  incident="Revoked session reuse", http=401,
                                  message="Session has been revoked."),
    "USER_DISABLED": dict(title="Session of a disabled account presented", severity="medium", outcome="blocked",
                          incident=None, http=401, message="Account is disabled."),
    "CONTEXT_CHANGE": dict(title="Session context changed (advisory)", severity="low", outcome="allowed",
                           incident=None, http=200, message="Network or browser context changed."),
    "SESSION_CONTEXT_MISMATCH": dict(
        title="Browser context changed (possible session reuse)", severity="medium", outcome="info",
        incident="Possible session reuse (browser context changed)", http=200,
        message="The session's browser context changed. This is advisory and does not confirm hijacking.",
    ),
    # ---- device proof -------------------------------------------------------
    "DEVICE_NOT_BOUND": dict(title="Protected request from a session with no verified device", severity="medium",
                             outcome="blocked", incident=None, http=403,
                             message="This session is not bound to a verified device."),
    "DEVICE_PROOF_MISSING": dict(title="Session used without device proof", severity="high", outcome="blocked",
                                 incident="Possible session replay (cookie without device proof)", http=401,
                                 message="Device proof headers are missing."),
    "DEVICE_UNREGISTERED": dict(title="Request from an unregistered device", severity="high", outcome="blocked",
                                incident="Unregistered device attempt", http=403,
                                message="Device is not registered."),
    "DEVICE_MISMATCH": dict(title="Device does not match the session", severity="high", outcome="blocked",
                            incident="Device / session mismatch", http=403,
                            message="Device is not bound to this session."),
    "DEVICE_REVOKED": dict(title="Revoked device used", severity="high", outcome="blocked",
                           incident="Revoked device used", http=403, message="Device trust has been revoked."),
    "INVALID_DEVICE_PROOF": dict(title="Invalid device signature", severity="high", outcome="blocked",
                                 incident="Invalid device proof", http=403,
                                 message="Device signature verification failed."),
    "CHALLENGE_INVALID": dict(title="Unknown verification challenge", severity="medium", outcome="blocked",
                              incident=None, http=400, message="Challenge is not valid."),
    "CHALLENGE_EXPIRED": dict(title="Expired verification challenge", severity="low", outcome="blocked",
                              incident=None, http=400, message="Challenge has expired."),
    "CHALLENGE_REUSED": dict(title="Verification challenge reused", severity="high", outcome="blocked",
                             incident="Challenge reuse", http=409, message="Challenge was already used."),
    # ---- replay -------------------------------------------------------------
    "REPLAY_DETECTED": dict(title="Replayed request (nonce already used)", severity="high", outcome="blocked",
                            incident="Token replay detected", http=409,
                            message="Request nonce was already used."),
    "REQUEST_EXPIRED": dict(title="Stale or future-dated request", severity="medium", outcome="blocked",
                            incident=None, http=401, message="Request timestamp is outside the allowed window."),
    "REQUEST_MALFORMED": dict(title="Malformed signed request", severity="low", outcome="blocked",
                              incident=None, http=400, message="Signed-request headers are malformed."),
    # ---- patterns -----------------------------------------------------------
    "SUSPICIOUS_BURST": dict(title="Burst of blocked requests", severity="high", outcome="blocked",
                             incident="Suspicious request pattern", http=429,
                             message="Too many rejected requests."),
    # ---- ordinary activity (info) ------------------------------------------
    "SIGNED_REQUEST_OK": dict(title="Signed request verified", severity="info", outcome="allowed", incident=None,
                              http=200, message="OK"),
    "LOGIN_SUCCESS": dict(title="User signed in", severity="info", outcome="allowed", incident=None, http=200, message=""),
    "NEW_DEVICE_LOGIN": dict(title="Login from a new browser context", severity="info", outcome="info",
                             incident=None, http=200, message=""),
    "LOGIN_FAILED": dict(title="Failed sign-in attempt", severity="low", outcome="info", incident=None, http=401, message=""),
    "ACCOUNT_LOCKED": dict(title="Account temporarily locked", severity="medium", outcome="blocked", incident=None,
                           http=401, message=""),
    "LOGOUT": dict(title="User signed out", severity="info", outcome="info", incident=None, http=200, message=""),
    "USER_REGISTERED": dict(title="New account registered", severity="info", outcome="info", incident=None, http=200, message=""),
    "SESSION_REVOKED": dict(title="Session revoked", severity="info", outcome="info", incident=None, http=200, message=""),
    "DEVICE_REGISTERED": dict(title="Device registered", severity="info", outcome="info", incident=None, http=200, message=""),
    "DEVICE_VERIFIED": dict(title="Device verified by challenge", severity="info", outcome="allowed", incident=None,
                            http=200, message=""),
    "DEVICE_TRUST_REVOKED": dict(title="Device trust revoked", severity="low", outcome="info", incident=None, http=200, message=""),
    "DEVICE_REMOVED": dict(title="Device removed", severity="info", outcome="info", incident=None, http=200, message=""),
    "REAUTH_FAILED": dict(title="Password re-entry failed", severity="medium", outcome="blocked", incident=None,
                          http=403, message="Password confirmation failed."),
    "CSRF_FAILED": dict(title="CSRF token check failed", severity="medium", outcome="blocked", incident=None,
                        http=400, message="CSRF token missing or invalid."),
    "SETTINGS_CHANGED": dict(title="Security settings changed", severity="info", outcome="info", incident=None, http=200, message=""),
    "SCAN_COMPLETED": dict(title="Threat scan completed", severity="info", outcome="info", incident=None, http=200, message=""),
    "REPORT_GENERATED": dict(title="Security report generated", severity="info", outcome="info", incident=None, http=200, message=""),
    "PASSWORD_CHANGED": dict(title="Password changed", severity="info", outcome="info", incident=None, http=200, message=""),
    # ---- Device Protection Connect + browser extension ---------------------------
    "PROTECTION_CONNECTED": dict(title="Device protection connected", severity="info", outcome="info", incident=None,
                                 http=200, message=""),
    "PROTECTION_DISCONNECTED": dict(title="Device protection disconnected", severity="info", outcome="info",
                                    incident=None, http=200, message=""),
    "PROTECTION_LOST": dict(title="Protection connection lost (no heartbeat)", severity="low", outcome="info",
                            incident=None, http=200, message=""),
    "EXTENSION_PAIRED": dict(title="Browser extension paired", severity="info", outcome="info", incident=None,
                             http=200, message=""),
    "EXTENSION_REVOKED": dict(title="Browser extension access revoked", severity="low", outcome="info", incident=None,
                              http=200, message=""),
    "EXTENSION_AUTH_FAILED": dict(title="Browser extension rejected (bad or revoked token)", severity="low",
                                  outcome="blocked", incident=None, http=401,
                                  message="Extension credential is not valid."),
    "EXTENSION_PAIR_FAILED": dict(title="Extension pairing code rejected", severity="low", outcome="blocked",
                                  incident=None, http=403, message="Pairing code is invalid or expired."),
    "WEB_THREAT_SUSPICIOUS": dict(title="Suspicious website flagged by the browser extension", severity="low",
                                  outcome="info", incident=None, http=200, message=""),
    "WEB_THREAT_DANGEROUS": dict(title="Dangerous website flagged by the browser extension", severity="medium",
                                 outcome="info", incident=None, http=200, message=""),
}


def reason(code: str) -> dict:
    return REASONS[code]


def event_label(code: str) -> str:
    return REASONS.get(code, {}).get("title", code.replace("_", " ").title())


def _request_context() -> tuple[str | None, str | None]:
    if has_request_context():
        return request.remote_addr, (request.headers.get("User-Agent") or "")[:255]
    return None, None


def record_security_event(
    code: str,
    *,
    user_id: int | None = None,
    session_id: int | None = None,
    device_id: int | None = None,
    detail: str = "",
    simulated: bool = False,
    ip: str | None = None,
    user_agent: str | None = None,
    check_burst: bool = True,
) -> tuple[int, int | None]:
    """Insert a security event and, per policy, open or update an incident.

    Returns (event_id, incident_id or None).
    """
    spec = REASONS[code]
    req_ip, req_ua = _request_context()
    event_id = db_exec(
        """INSERT INTO security_events
           (event_type, title, severity, outcome, user_id, session_id, device_id,
            ip_address, user_agent, detail, is_simulated, created_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
        (code, spec["title"], spec["severity"], spec["outcome"], user_id, session_id, device_id,
         ip or req_ip, (user_agent or req_ua), (detail or "")[:500], 1 if simulated else 0, ts()),
    )

    incident_id = None
    if spec["incident"]:
        incident_id = _open_incident(spec, event_id, user_id, session_id, detail, simulated)

    if check_burst and spec["outcome"] == "blocked" and code != "SUSPICIOUS_BURST" and code in _BURST_CODES:
        _burst_check(user_id, session_id, ip or req_ip, simulated)
    from security.notifications import dispatch_event
    dispatch_event(event_id, code, spec["outcome"], user_id, simulated)
    return event_id, incident_id


# Reasons that count toward the "suspicious request pattern" detector.
_BURST_CODES = {
    "SESSION_SECRET_MISMATCH", "SESSION_REVOKED_REUSE", "DEVICE_NOT_BOUND", "DEVICE_PROOF_MISSING",
    "DEVICE_UNREGISTERED", "DEVICE_MISMATCH", "DEVICE_REVOKED", "INVALID_DEVICE_PROOF", "REPLAY_DETECTED",
    "REQUEST_EXPIRED", "REQUEST_MALFORMED", "SESSION_EXPIRED", "SESSION_UNKNOWN", "SESSION_MALFORMED",
}


def _open_incident(spec, event_id, user_id, session_id, detail, simulated) -> int:
    """Create an incident, or bump the counter of a matching open one (de-duplication)."""
    now = ts()
    since = ts(utcnow() - timedelta(minutes=10))
    existing = db_one(
        """SELECT id FROM incidents
           WHERE incident_type = ? AND status = 'open' AND last_seen_at >= ?
             AND COALESCE(session_id, 0) = COALESCE(?, 0) AND is_simulated = ?""",
        (spec["incident"], since, session_id, 1 if simulated else 0),
    )
    if existing:
        db_exec("UPDATE incidents SET occurrences = occurrences + 1, last_seen_at = ?, event_id = ? WHERE id = ?",
                (now, event_id, existing["id"]))
        return existing["id"]
    description = spec["title"] + (f" - {detail}" if detail else "")
    return db_exec(
        """INSERT INTO incidents
           (incident_type, severity, description, status, user_id, session_id, event_id,
            occurrences, is_simulated, created_at, last_seen_at)
           VALUES (?,?,?,'open',?,?,?,1,?,?,?)""",
        (spec["incident"], spec["severity"], description[:500], user_id, session_id, event_id,
         1 if simulated else 0, now, now),
    )


def _burst_check(user_id, session_id, ip, simulated) -> None:
    """Raise one 'suspicious request pattern' incident when blocked requests pile up."""
    threshold = get_setting("burst_threshold")
    window = get_setting("burst_window_minutes")
    since = ts(utcnow() - timedelta(minutes=window))
    column, value = ("session_id", session_id) if session_id else ("ip_address", ip)
    if value is None:
        return
    codes = ",".join("?" for _ in _BURST_CODES)
    blocked = db_count(
        f"""SELECT COUNT(*) FROM security_events
            WHERE outcome = 'blocked' AND created_at >= ? AND {column} = ? AND event_type IN ({codes})""",
        (since, value, *sorted(_BURST_CODES)),
    )
    if blocked < threshold:
        return
    already = db_count(
        f"SELECT COUNT(*) FROM security_events WHERE event_type = 'SUSPICIOUS_BURST' AND created_at >= ? AND {column} = ?",
        (since, value),
    )
    if already:
        return
    record_security_event(
        "SUSPICIOUS_BURST", user_id=user_id, session_id=session_id,
        detail=f"{blocked} rejected requests within {window} minute(s) (threshold {threshold})",
        simulated=simulated, ip=ip, check_burst=False,
    )


def handle_auth_failure(result, *, ip: str | None = None, path: str = "", method: str = "") -> None:
    """Record the event for a session credential that failed authentication."""
    if result.code == "NO_COOKIE":
        return
    sess = result.session
    record_security_event(
        result.code,
        user_id=sess["user_id"] if sess else None,
        session_id=sess["id"] if sess else None,
        detail=f"{method} {path}".strip(),
        simulated=bool(sess and sess["is_test"]),
        ip=ip,
    )
