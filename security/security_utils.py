"""Small, dependency-free helpers shared by the security modules."""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from datetime import datetime, timezone

DT_FMT = "%Y-%m-%d %H:%M:%S"

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,}$")
NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")


# ---------------------------------------------------------------- time helpers
def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def ts(dt: datetime | None = None) -> str:
    """Format a datetime as the UTC string stored in the database."""
    return (dt or utcnow()).astimezone(timezone.utc).strftime(DT_FMT)


def parse_ts(value: str) -> datetime:
    return datetime.strptime(value, DT_FMT).replace(tzinfo=timezone.utc)


def to_local(value: str | None, offset_minutes: int, fmt: str = "%d %b %Y, %H:%M:%S") -> str:
    """Convert a stored UTC string into the configured display time zone."""
    if not value:
        return "-"
    try:
        from datetime import timedelta
        return (parse_ts(value) + timedelta(minutes=offset_minutes)).strftime(fmt)
    except ValueError:
        return value


# ------------------------------------------------------------ encoding / hashes
def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64_any_decode(value: str) -> bytes:
    """Decode standard or URL-safe base64, with or without padding."""
    value = (value or "").strip()
    if not value:
        raise ValueError("empty base64 value")
    value = value.replace("-", "+").replace("_", "/")
    value += "=" * (-len(value) % 4)
    return base64.b64decode(value, validate=True)


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def keyed_hash(secret_key: str, value: str) -> str:
    """HMAC-SHA256 used as the 'verifier' stored instead of raw session secrets."""
    return hmac.new(secret_key.encode("utf-8"), value.encode("utf-8"), hashlib.sha256).hexdigest()


def random_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def safe_equals(a: str, b: str) -> bool:
    return hmac.compare_digest((a or "").encode("utf-8"), (b or "").encode("utf-8"))


def mask_session_id(public_id: str | None) -> str:
    if not public_id:
        return "-"
    if len(public_id) <= 8:
        return public_id[:2] + "****"
    return f"{public_id[:4]}****{public_id[-4:]}"


# ------------------------------------------------------------------ validation
def password_errors(password: str, username: str = "", min_length: int = 10) -> list[str]:
    errors: list[str] = []
    if len(password) < min_length:
        errors.append(f"Use at least {min_length} characters.")
    if len(password) > 128:
        errors.append("Use at most 128 characters.")
    classes = sum(
        bool(re.search(pattern, password)) for pattern in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]")
    )
    if classes < 3:
        errors.append("Mix at least three of: lowercase, uppercase, numbers, symbols.")
    if username and len(username) >= 3 and username.lower() in password.lower():
        errors.append("Password must not contain your username.")
    return errors


def clean_text(value: str | None, max_length: int) -> str:
    """Trim, collapse whitespace and drop control characters."""
    value = re.sub(r"[\x00-\x1f\x7f]", "", value or "")
    return re.sub(r"\s+", " ", value).strip()[:max_length]


# ------------------------------------------------------------ signed-request format
def canonical_request(method: str, path: str, timestamp: str, nonce: str, body: bytes) -> bytes:
    """
    The exact byte string a device signs for every protected request.
    The browser (static/js/device.js) builds the identical string.
    """
    return "\n".join(["v1", method.upper(), path, str(timestamp), nonce, sha256_hex(body)]).encode("utf-8")


def challenge_message(challenge_id: str, challenge: str) -> bytes:
    """The exact byte string a device signs when answering a server challenge."""
    return f"SESSION-ARMOR-CHALLENGE-V1:{challenge_id}:{challenge}".encode("utf-8")
