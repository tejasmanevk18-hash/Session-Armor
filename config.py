"""
Central configuration for Session Armor.

All secrets come from environment variables (or a local .env file).
If SA_SECRET_KEY is not provided, a random key is generated once and stored in
instance/.secret_key so the demo works on first run without hardcoded secrets.
"""
import json
import os
import secrets
from pathlib import Path

try:  # python-dotenv is optional at runtime; .env support is a convenience
    from dotenv import load_dotenv

    load_dotenv(Path(__file__).resolve().parent / ".env")
except ImportError:  # pragma: no cover
    pass

BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"


def env_bool(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def _load_secret_key() -> str:
    """Return the application secret (env var first, else a generated local key)."""
    key = os.environ.get("SA_SECRET_KEY", "").strip()
    if len(key) >= 32:
        return key
    INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
    key_file = INSTANCE_DIR / ".secret_key"
    if key_file.exists():
        stored = key_file.read_text(encoding="utf-8").strip()
        if len(stored) >= 32:
            return stored
    generated = secrets.token_hex(32)
    key_file.write_text(generated, encoding="utf-8")
    try:
        os.chmod(key_file, 0o600)
    except OSError:  # Windows may ignore POSIX permissions
        pass
    return generated


ENVIRONMENT = os.environ.get("SA_ENV", "development").lower()


def _load_firebase_web_config() -> dict:
    raw = os.environ.get("SA_FIREBASE_WEB_CONFIG", "").strip()
    if not raw:
        return {}
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("SA_FIREBASE_WEB_CONFIG must contain a JSON object.")
    return value


class Config:
    ENVIRONMENT = ENVIRONMENT
    SECRET_KEY = _load_secret_key()
    TEST_DATABASE = os.environ.get("SA_TEST_DATABASE", "")
    DATABASE_URL = os.environ.get("SA_DATABASE_URL", "").strip()
    DATABASE_CONNECT_TIMEOUT = env_int("SA_DATABASE_CONNECT_TIMEOUT", 10)

    # --- Session cookie (the authenticated server-side session) -----------------
    COOKIE_NAME = "sa_session"
    # "Secure" cookies need HTTPS. Browsers accept them on localhost, but not every
    # browser on 127.0.0.1, so development defaults to off and production to on.
    COOKIE_SECURE = env_bool("SA_COOKIE_SECURE", ENVIRONMENT == "production")
    COOKIE_SAMESITE = os.environ.get("SA_COOKIE_SAMESITE", "Strict")

    # --- Flask's own signed cookie (only used for the pre-login CSRF token) -----
    SESSION_COOKIE_NAME = "sa_pre"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = COOKIE_SAMESITE
    SESSION_COOKIE_SECURE = COOKIE_SECURE

    MAX_CONTENT_LENGTH = 64 * 1024  # small request bodies only
    DISPLAY_UTC_OFFSET_MINUTES = env_int("SA_DISPLAY_UTC_OFFSET_MINUTES", 330)  # IST

    # --- Authentication policy --------------------------------------------------
    PASSWORD_MIN_LENGTH = 8
    MAX_FAILED_LOGINS = 5
    LOCKOUT_MINUTES = 10

    # --- Device verification ----------------------------------------------------
    MAX_DEVICES_PER_USER = 10
    CHALLENGE_TTL_SECONDS = 120
    MOBILE_ACCESS_TTL_HOURS = env_int("SA_MOBILE_ACCESS_TTL_HOURS", 24)
    MOBILE_REFRESH_TTL_DAYS = env_int("SA_MOBILE_REFRESH_TTL_DAYS", 30)
    MOBILE_TUNNEL_ENDPOINT = os.environ.get("SA_MOBILE_TUNNEL_ENDPOINT", "").strip()
    MOBILE_TUNNEL_PUBLIC_KEY = os.environ.get("SA_MOBILE_TUNNEL_PUBLIC_KEY", "").strip()
    MOBILE_TUNNEL_ALLOWED_IPS = os.environ.get("SA_MOBILE_TUNNEL_ALLOWED_IPS", "0.0.0.0/0, ::/0").strip()
    MOBILE_TUNNEL_DNS = os.environ.get("SA_MOBILE_TUNNEL_DNS", "1.1.1.1").strip()
    MOBILE_TUNNEL_CONTROL_URL = os.environ.get("SA_MOBILE_TUNNEL_CONTROL_URL", "").strip()
    MOBILE_TUNNEL_CONTROL_TOKEN = os.environ.get("SA_MOBILE_TUNNEL_CONTROL_TOKEN", "").strip()

    # Extra origins allowed to call /api/ext/* (chrome-extension:// origins are always allowed; bearer-token auth).
    EXTENSION_ORIGINS = [o.strip() for o in os.environ.get("SA_EXTENSION_ORIGINS", "").split(",") if o.strip()]

    # Firebase Web settings are public identifiers. The Admin service-account file path is server-only.
    FIREBASE_WEB_CONFIG = _load_firebase_web_config()
    FIREBASE_VAPID_KEY = os.environ.get("SA_FIREBASE_VAPID_KEY", "").strip()
    FIREBASE_CREDENTIALS = os.environ.get("SA_FIREBASE_CREDENTIALS", "").strip()

    # Brevo Transactional Email credentials are server-only and are never passed to templates.
    BREVO_API_KEY = os.environ.get("BREVO_API_KEY", "").strip()
    BREVO_SENDER_EMAIL = os.environ.get("BREVO_SENDER_EMAIL", "").strip()
    BREVO_SENDER_NAME = os.environ.get("BREVO_SENDER_NAME", "").strip()
    SA_PUBLIC_URL = os.environ.get("SA_PUBLIC_URL", "").strip().rstrip("/")
    SA_CHROME_EXTENSION_ID = os.environ.get("SA_CHROME_EXTENSION_ID", "").strip()
    SA_CHROME_STORE_URL = os.environ.get("SA_CHROME_STORE_URL", "").strip()

    TESTING = ENVIRONMENT == "testing"


# Runtime-editable settings (stored in the `settings` table, edited on /settings).
SETTINGS_SPEC = {
    "session_lifetime_minutes": {
        "label": "Session lifetime (minutes)", "default": 60, "min": 5, "max": 1440,
        "help": "Absolute lifetime of a session, no matter how active it is.",
    },
    "idle_timeout_minutes": {
        "label": "Idle timeout (minutes)", "default": 30, "min": 1, "max": 240,
        "help": "A session with no requests for this long is expired.",
    },
    "nonce_window_seconds": {
        "label": "Signed-request window (seconds)", "default": 60, "min": 10, "max": 600,
        "help": "Maximum clock difference accepted for a signed request timestamp.",
    },
    "burst_threshold": {
        "label": "Burst threshold (blocked requests)", "default": 5, "min": 2, "max": 20,
        "help": "Blocked requests inside the window that raise a 'suspicious request pattern' incident.",
    },
    "burst_window_minutes": {
        "label": "Burst window (minutes)", "default": 5, "min": 1, "max": 60,
        "help": "Time window used for the burst detector.",
    },
    "log_context_changes": {
        "label": "Log IP / browser changes on a session", "default": 1, "min": 0, "max": 1,
        "help": "Advisory signal only. IP address and User-Agent can change legitimately and are never used as proof of identity.",
        "boolean": True,
    },
}
