"""
Server-side session management.

Design:
* The browser holds one cookie:  <public_id>.<secret>   (both random, opaque).
* The database stores public_id and HMAC(server_key, secret). The raw secret is
  never stored, so a database leak does not yield usable session cookies.
* A brand-new session (new identifier AND secret) is issued at every login,
  which prevents session fixation. Any previous session is revoked.
* Sessions have an absolute expiry and an idle timeout, and can be revoked.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from flask import current_app, g, session as flask_session

from database import db_all, db_exec, db_one, get_db, get_setting
from security import detection_engine
from security.security_utils import keyed_hash, parse_ts, random_token, safe_equals, ts, utcnow


@dataclass
class AuthResult:
    ok: bool
    code: str
    session: object = None
    user: object = None


def _secret_hash(secret: str) -> str:
    return keyed_hash(current_app.config["SECRET_KEY"], "session-secret|" + secret)


def create_session(user_id: int, *, ip: str | None = None, user_agent: str | None = None,
                   is_test: bool = False, lifetime_minutes: int | None = None,
                   expires_at: str | None = None, last_activity: str | None = None):
    """Create a session row. Returns (session_row, cookie_token)."""
    now = utcnow()
    if expires_at is None:
        expires_at = ts(now + timedelta(minutes=lifetime_minutes or get_setting("session_lifetime_minutes")))
    public_id = random_token(12)
    secret = random_token(32)
    ua = (user_agent or "")[:255]
    session_id = db_exec(
        """INSERT INTO sessions
           (public_id, secret_hash, user_id, csrf_token, status, created_at, last_activity, expires_at,
            ip_address, user_agent, last_ip, last_user_agent, is_test)
           VALUES (?,?,?,?, 'active', ?,?,?, ?,?,?,?, ?)""",
        (public_id, _secret_hash(secret), user_id, random_token(24), ts(now), last_activity or ts(now),
         expires_at, ip, ua, ip, ua, 1 if is_test else 0),
    )
    row = db_one("SELECT * FROM sessions WHERE id = ?", (session_id,))
    return row, f"{public_id}.{secret}"


def authenticate_token(token: str | None) -> AuthResult:
    """Validate a cookie token. Never trusts anything but the server-side record."""
    if not token:
        return AuthResult(False, "NO_COOKIE")
    if len(token) > 200 or token.count(".") != 1:
        return AuthResult(False, "SESSION_MALFORMED")
    public_id, secret = token.split(".", 1)
    row = db_one(
        """SELECT s.*, u.is_active AS user_is_active FROM sessions s
           JOIN users u ON u.id = s.user_id WHERE s.public_id = ?""",
        (public_id,),
    )
    if row is None:
        return AuthResult(False, "SESSION_UNKNOWN")
    # Check the secret first: someone without it learns nothing about the session state.
    if not safe_equals(row["secret_hash"], _secret_hash(secret)):
        return AuthResult(False, "SESSION_SECRET_MISMATCH", session=row)
    if row["status"] == "revoked":
        return AuthResult(False, "SESSION_REVOKED_REUSE", session=row)

    now = utcnow()
    if row["status"] == "expired" or parse_ts(row["expires_at"]) <= now:
        _mark_expired(row, "absolute lifetime reached")
        return AuthResult(False, "SESSION_EXPIRED", session=row)
    idle_limit = parse_ts(row["last_activity"]) + timedelta(minutes=get_setting("idle_timeout_minutes"))
    if idle_limit <= now:
        _mark_expired(row, "idle timeout")
        return AuthResult(False, "SESSION_IDLE_TIMEOUT", session=row)
    if not row["user_is_active"]:
        revoke_session(row["id"], reason="account disabled", record=False)
        return AuthResult(False, "USER_DISABLED", session=row)

    user = db_one("SELECT * FROM users WHERE id = ?", (row["user_id"],))
    return AuthResult(True, "OK", session=row, user=user)


def _mark_expired(row, reason: str) -> None:
    db_exec("UPDATE sessions SET status = 'expired', revoked_reason = ? WHERE id = ? AND status = 'active'",
            (reason, row["id"]))


def touch_session(row, ip: str | None, user_agent: str | None) -> None:
    """Update last-activity and log (never block on) a change of IP / browser."""
    ua = (user_agent or "")[:255]
    ip_changed = (ip or "") != (row["last_ip"] or "")
    ua_changed = ua != (row["last_user_agent"] or "")
    changed = ip_changed or ua_changed
    if changed and get_setting("log_context_changes"):
        code = "SESSION_CONTEXT_MISMATCH" if ua_changed else "CONTEXT_CHANGE"
        parts = (["IP address changed"] if ip_changed else [])
        if ua_changed:
            parts.append("Browser User-Agent changed")
        detection_engine.record_security_event(
            code, user_id=row["user_id"], session_id=row["id"], device_id=row["device_id"],
            detail="; ".join(parts) + " (advisory signal only; not proof of hijacking)",
            simulated=bool(row["is_test"]), ip=ip, user_agent=ua, check_burst=False)
    db_exec("UPDATE sessions SET last_activity = ?, last_ip = ?, last_user_agent = ? WHERE id = ?",
            (ts(), ip, ua, row["id"]))


def revoke_session(session_id: int, *, by_user_id: int | None = None, reason: str = "revoked",
                   record: bool = True) -> bool:
    """Make a session permanently unusable. Returns True if it was active."""
    row = db_one("SELECT * FROM sessions WHERE id = ?", (session_id,))
    if row is None or row["status"] != "active":
        return False
    db_exec("UPDATE sessions SET status = 'revoked', revoked_at = ?, revoked_reason = ?, revoked_by = ? WHERE id = ?",
            (ts(), reason, by_user_id, session_id))
    if record:
        detection_engine.record_security_event(
            "SESSION_REVOKED", user_id=row["user_id"], session_id=session_id,
            detail=f"Reason: {reason}", simulated=bool(row["is_test"]), check_burst=False)
    return True


def revoke_all_for_user(user_id: int, *, except_session_id: int | None = None, by_user_id: int | None = None,
                        reason: str = "revoked by user") -> int:
    rows = db_all("SELECT id FROM sessions WHERE user_id = ? AND status = 'active' AND is_test = 0", (user_id,))
    count = 0
    for r in rows:
        if r["id"] != except_session_id and revoke_session(r["id"], by_user_id=by_user_id, reason=reason):
            count += 1
    return count


def expire_stale_sessions() -> int:
    """Housekeeping: mark overdue active sessions as expired. Returns how many."""
    db = get_db()
    cur = db.execute(
        "UPDATE sessions SET status = 'expired', revoked_reason = 'absolute lifetime reached' "
        "WHERE status = 'active' AND expires_at <= ?", (ts(),))
    db.commit()
    return cur.rowcount


# ------------------------------------------------------------------- cookie helpers
def set_session_cookie(response, token: str, expires_at: str, persistent: bool = True) -> None:
    """persistent=False ("Remember me" unticked) issues a browser-session cookie that disappears when the
    browser closes. The server-side expiry and idle timeout apply either way."""
    response.set_cookie(
        current_app.config["COOKIE_NAME"], token,
        expires=parse_ts(expires_at) if persistent else None, httponly=True,
        secure=current_app.config["COOKIE_SECURE"],
        samesite=current_app.config["COOKIE_SAMESITE"], path="/",
    )


def clear_session_cookie(response) -> None:
    response.delete_cookie(current_app.config["COOKIE_NAME"], path="/",
                           httponly=True, secure=current_app.config["COOKIE_SECURE"],
                           samesite=current_app.config["COOKIE_SAMESITE"])


# ---------------------------------------------------------------------------- CSRF
def csrf_token() -> str:
    """Per-session token when signed in; a signed pre-login token otherwise."""
    if g.get("session") is not None:
        return g.session["csrf_token"]
    token = flask_session.get("csrf")
    if not token:
        token = random_token(24)
        flask_session["csrf"] = token
    return token


def csrf_valid(submitted: str | None) -> bool:
    expected = g.session["csrf_token"] if g.get("session") is not None else flask_session.get("csrf")
    return bool(expected and submitted and safe_equals(expected, submitted))
