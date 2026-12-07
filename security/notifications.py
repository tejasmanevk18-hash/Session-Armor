"""Firebase Cloud Messaging delivery for real Session Armor security events."""
from pathlib import Path

from flask import current_app

from database import db_all, db_exec

_APP_NAME = "session-armor-fcm"
_REQUIRED_WEB_KEYS = ("apiKey", "projectId", "messagingSenderId", "appId")
_PUBLIC_WEB_KEYS = {
    "apiKey",
    "authDomain",
    "databaseURL",
    "projectId",
    "storageBucket",
    "messagingSenderId",
    "appId",
    "measurementId",
}
_HIJACK_CODES = {
    "SESSION_CONTEXT_MISMATCH",
    "SESSION_SECRET_MISMATCH",
    "SESSION_REVOKED_REUSE",
    "DEVICE_PROOF_MISSING",
    "DEVICE_UNREGISTERED",
    "DEVICE_MISMATCH",
    "DEVICE_REVOKED",
    "INVALID_DEVICE_PROOF",
    "CHALLENGE_REUSED",
    "REPLAY_DETECTED",
    "SUSPICIOUS_BURST",
}
_FIXED_MESSAGES = {
    "USER_REGISTERED": ("Registration Successful", "Your Session Armor account was created.", "/login"),
    "LOGIN_SUCCESS": ("Login Successful", "A sign-in to your Session Armor account succeeded.", "/dashboard"),
    "NEW_DEVICE_LOGIN": (
        "New Device Login",
        "A sign-in came from a browser context not seen before. Review your active sessions.",
        "/sessions",
    ),
    "ACCOUNT_LOCKED": (
        "Suspicious Login Attempt",
        "Repeated failed sign-ins triggered the account lockout.",
        "/events",
    ),
    "LOGOUT": ("Logout Successful", "A Session Armor session was signed out.", "/dashboard"),
    "PROTECTION_CONNECTED": ("Protection Started", "Device protection is now active.", "/protection"),
    "PROTECTION_DISCONNECTED": ("Protection Stopped", "Device protection has stopped.", "/protection"),
    "PROTECTION_LOST": (
        "Protection Stopped",
        "The protection connection was lost. Check your device connection.",
        "/protection",
    ),
}
_configuration_warning_logged = False


def is_configured() -> bool:
    """True only when public web settings and a local Admin credential file are available."""
    config = current_app.config.get("FIREBASE_WEB_CONFIG") or {}
    credentials_path = current_app.config.get("FIREBASE_CREDENTIALS") or ""
    return (
        all(isinstance(config.get(key), str) and config[key].strip() for key in _REQUIRED_WEB_KEYS)
        and bool(current_app.config.get("FIREBASE_VAPID_KEY"))
        and bool(credentials_path)
        and Path(credentials_path).is_file()
    )


def public_web_config() -> dict:
    """Return only the public Firebase Web App config; never expose Admin credentials."""
    config = current_app.config.get("FIREBASE_WEB_CONFIG") or {}
    return {
        key: config[key]
        for key in _PUBLIC_WEB_KEYS
        if isinstance(config.get(key), str)
    }


def _notification(code: str, outcome: str):
    if code in _FIXED_MESSAGES:
        title, body, path = _FIXED_MESSAGES[code]
        return title, body, path
    if code in _HIJACK_CODES:
        return (
            "Session Armor – Security Alert",
            "Possible Session Hijacking Attempt Detected! Suspicious session activity was detected on another browser.",
            "/events",
        )
    if outcome == "blocked":
        return (
            "Threat Successfully Blocked",
            "Session Armor blocked a suspicious request to protect your account.",
            "/events",
        )
    return None


def _admin_app():
    import firebase_admin
    from firebase_admin import credentials
    from firebase_admin.exceptions import FirebaseError

    try:
        try:
            return firebase_admin.get_app(_APP_NAME)
        except ValueError:
            certificate = credentials.Certificate(current_app.config["FIREBASE_CREDENTIALS"])
            return firebase_admin.initialize_app(certificate, name=_APP_NAME)
    except (FirebaseError, OSError, ValueError) as exc:
        current_app.logger.error(
            "Firebase Admin initialization failed (%s); push delivery is unavailable.",
            type(exc).__name__,
        )
        return None


def dispatch_event(event_id: int, code: str, outcome: str, user_id: int | None, simulated: bool) -> None:
    """Send one generic push per actual event to every registered FID owned by that user."""
    global _configuration_warning_logged
    if simulated or user_id is None:
        return
    notification = _notification(code, outcome)
    if notification is None:
        return
    rows = db_all("SELECT fid FROM fcm_installations WHERE user_id = ?", (user_id,))
    if not rows:
        return
    if not is_configured():
        if not _configuration_warning_logged:
            current_app.logger.warning(
                "Push event %s was not delivered: Firebase Web settings or Admin credentials are not configured.",
                event_id,
            )
            _configuration_warning_logged = True
        return

    from firebase_admin import messaging
    from firebase_admin.exceptions import FirebaseError

    admin_app = _admin_app()
    if admin_app is None:
        return
    title, body, path = notification
    data = {
        "event_id": str(event_id),
        "title": title,
        "body": body,
        "url": path,
    }
    fids = [row["fid"] for row in rows]
    for offset in range(0, len(fids), 500):
        batch = fids[offset:offset + 500]
        message = messaging.MulticastMessage(
            data=data,
            fids=batch,
            webpush=messaging.WebpushConfig(headers={"Urgency": "high"}),
        )
        try:
            result = messaging.send_each_for_multicast(message, app=admin_app)
        except FirebaseError as exc:
            current_app.logger.error(
                "Firebase push delivery failed for event %s (%s).",
                event_id,
                type(exc).__name__,
            )
            continue
        for fid, response in zip(batch, result.responses):
            if response.success:
                continue
            if isinstance(response.exception, messaging.UnregisteredError):
                db_exec("DELETE FROM fcm_installations WHERE fid = ? AND user_id = ?", (fid, user_id))
            else:
                current_app.logger.warning(
                    "Firebase rejected a push for event %s (%s); the installation was retained.",
                    event_id,
                    type(response.exception).__name__,
                )
