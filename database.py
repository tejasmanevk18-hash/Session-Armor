"""
SQLite access layer for Session Armor.

* The schema is created automatically on first start (init_db).
* Foreign keys are enforced (PRAGMA foreign_keys = ON on every connection).
* The .db file opens directly in DB Browser for SQLite.
"""
import sqlite3

from flask import current_app, g

from config import SETTINGS_SPEC
from security.security_utils import ts

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT NOT NULL UNIQUE COLLATE NOCASE CHECK (length(username) BETWEEN 3 AND 32),
    email           TEXT NOT NULL UNIQUE COLLATE NOCASE,
    display_name    TEXT NOT NULL DEFAULT '',
    password_hash   TEXT NOT NULL,
    role            TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
    is_active       INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    failed_logins   INTEGER NOT NULL DEFAULT 0,
    locked_until    TEXT,
    created_at      TEXT NOT NULL,
    last_login_at   TEXT
);

CREATE TABLE IF NOT EXISTS devices (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    device_uid          TEXT NOT NULL UNIQUE,
    user_id             INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    browser             TEXT NOT NULL DEFAULT 'Unknown',
    public_key          TEXT NOT NULL,
    key_fingerprint     TEXT NOT NULL UNIQUE,
    verification_status TEXT NOT NULL DEFAULT 'unverified'
                        CHECK (verification_status IN ('unverified', 'verified', 'failed')),
    trust_status        TEXT NOT NULL DEFAULT 'untrusted'
                        CHECK (trust_status IN ('untrusted', 'trusted', 'revoked')),
    failed_attempts     INTEGER NOT NULL DEFAULT 0,
    registered_at       TEXT NOT NULL,
    last_verified_at    TEXT,
    last_active_at      TEXT,
    is_test             INTEGER NOT NULL DEFAULT 0 CHECK (is_test IN (0, 1))
);

CREATE TABLE IF NOT EXISTS sessions (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    public_id       TEXT NOT NULL UNIQUE,          -- random opaque identifier (in the cookie)
    secret_hash     TEXT NOT NULL,                 -- HMAC verifier of the cookie secret (never the secret)
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id       INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    csrf_token      TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked', 'expired')),
    created_at      TEXT NOT NULL,
    last_activity   TEXT NOT NULL,
    expires_at      TEXT NOT NULL,
    revoked_at      TEXT,
    revoked_reason  TEXT,
    revoked_by      INTEGER REFERENCES users(id) ON DELETE SET NULL,
    ip_address      TEXT,
    user_agent      TEXT,
    last_ip         TEXT,
    last_user_agent TEXT,
    is_test         INTEGER NOT NULL DEFAULT 0 CHECK (is_test IN (0, 1))
);

CREATE TABLE IF NOT EXISTS verification_challenges (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    challenge_id    TEXT NOT NULL UNIQUE,
    challenge       TEXT NOT NULL,
    device_id       INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id      INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    created_at      TEXT NOT NULL,
    expires_at      TEXT NOT NULL,
    used_at         TEXT
);

CREATE TABLE IF NOT EXISTS used_nonces (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    nonce             TEXT NOT NULL UNIQUE,
    session_id        INTEGER REFERENCES sessions(id) ON DELETE SET NULL,
    device_id         INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    request_timestamp INTEGER NOT NULL,
    seen_at           TEXT NOT NULL,
    expires_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS security_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type  TEXT NOT NULL,
    title       TEXT NOT NULL,
    severity    TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    outcome     TEXT NOT NULL CHECK (outcome IN ('blocked', 'allowed', 'info')),
    user_id     INTEGER REFERENCES users(id) ON DELETE SET NULL,
    session_id  INTEGER REFERENCES sessions(id) ON DELETE SET NULL,
    device_id   INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    ip_address  TEXT,
    user_agent  TEXT,
    detail      TEXT,
    is_simulated INTEGER NOT NULL DEFAULT 0 CHECK (is_simulated IN (0, 1)),
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_type TEXT NOT NULL,
    severity      TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    description   TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'reviewed')),
    user_id       INTEGER REFERENCES users(id) ON DELETE SET NULL,
    session_id    INTEGER REFERENCES sessions(id) ON DELETE SET NULL,
    event_id      INTEGER REFERENCES security_events(id) ON DELETE SET NULL,
    occurrences   INTEGER NOT NULL DEFAULT 1,
    is_simulated  INTEGER NOT NULL DEFAULT 0 CHECK (is_simulated IN (0, 1)),
    created_at    TEXT NOT NULL,
    last_seen_at  TEXT NOT NULL,
    reviewed_at   TEXT,
    reviewed_by   INTEGER REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS simulation_results (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id           INTEGER REFERENCES users(id) ON DELETE SET NULL,
    sim_key           TEXT NOT NULL,
    name              TEXT NOT NULL,
    attack_status     TEXT NOT NULL,
    detection_result  TEXT NOT NULL,
    prevention_result TEXT NOT NULL,
    outcome_label     TEXT NOT NULL,
    test_passed       INTEGER NOT NULL CHECK (test_passed IN (0, 1)),
    explanation       TEXT NOT NULL,
    steps_json        TEXT NOT NULL,
    duration_ms       INTEGER NOT NULL DEFAULT 0,
    created_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS login_activity (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER REFERENCES users(id) ON DELETE SET NULL,
    username    TEXT NOT NULL,
    success     INTEGER NOT NULL CHECK (success IN (0, 1)),
    reason      TEXT,
    ip_address  TEXT,
    user_agent  TEXT,
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key         TEXT PRIMARY KEY,
    value       TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    updated_by  INTEGER REFERENCES users(id) ON DELETE SET NULL
);

-- ---- Device Protection Connect (additive tables; no existing table is altered) ----------
CREATE TABLE IF NOT EXISTS protection_sessions (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id           INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id         INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    session_id        INTEGER REFERENCES sessions(id) ON DELETE SET NULL,
    status            TEXT NOT NULL DEFAULT 'connected' CHECK (status IN ('connected', 'disconnected')),
    connected_at      TEXT NOT NULL,
    last_heartbeat_at TEXT NOT NULL,
    heartbeat_count   INTEGER NOT NULL DEFAULT 0,
    disconnected_at   TEXT,
    disconnect_reason TEXT
);

CREATE TABLE IF NOT EXISTS extension_pairings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash   TEXT NOT NULL UNIQUE,              -- HMAC of the one-time code (never the code)
    created_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL,
    used_at     TEXT
);

CREATE TABLE IF NOT EXISTS extension_clients (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    client_uid      TEXT NOT NULL UNIQUE,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id       INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    name            TEXT NOT NULL,
    browser         TEXT NOT NULL DEFAULT 'Chrome',
    version         TEXT NOT NULL DEFAULT '',
    token_hash      TEXT NOT NULL UNIQUE,          -- HMAC of the bearer token (never the token)
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    enabled         INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    pages_checked   INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL,
    last_seen_at    TEXT,
    revoked_at      TEXT,
    paired_ip       TEXT
);

CREATE TABLE IF NOT EXISTS web_threat_reports (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_id   INTEGER REFERENCES extension_clients(id) ON DELETE SET NULL,
    host        TEXT NOT NULL,                     -- hostname only: never a path, query or page content
    scheme      TEXT NOT NULL,
    level       TEXT NOT NULL CHECK (level IN ('suspicious', 'dangerous')),
    score       INTEGER NOT NULL,
    reasons     TEXT NOT NULL,                     -- JSON list of reason codes
    occurrences INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS fcm_installations (
    fid         TEXT PRIMARY KEY CHECK (length(fid) BETWEEN 10 AND 128),
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id  INTEGER REFERENCES sessions(id) ON DELETE SET NULL,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS password_reset_requests (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    request_hash        TEXT NOT NULL UNIQUE,
    user_id             INTEGER REFERENCES users(id) ON DELETE CASCADE,
    email_hash          TEXT NOT NULL,
    ip_hash             TEXT NOT NULL,
    otp_hash            TEXT,
    attempts            INTEGER NOT NULL DEFAULT 0,
    created_at          TEXT NOT NULL,
    expires_at          TEXT NOT NULL,
    verified_at         TEXT,
    reset_grant_hash    TEXT,
    grant_expires_at    TEXT,
    used_at             TEXT
);

CREATE INDEX IF NOT EXISTS idx_prot_user_status     ON protection_sessions(user_id, status);
CREATE INDEX IF NOT EXISTS idx_extclients_user      ON extension_clients(user_id, status);
CREATE INDEX IF NOT EXISTS idx_webthreats_user_time ON web_threat_reports(user_id, last_seen_at);
CREATE INDEX IF NOT EXISTS idx_fcm_installations_user ON fcm_installations(user_id);
CREATE INDEX IF NOT EXISTS idx_pairings_expires     ON extension_pairings(expires_at);
CREATE INDEX IF NOT EXISTS idx_password_reset_email_time ON password_reset_requests(email_hash, created_at);
CREATE INDEX IF NOT EXISTS idx_password_reset_ip_time ON password_reset_requests(ip_hash, created_at);

CREATE INDEX IF NOT EXISTS idx_sessions_user_status ON sessions(user_id, status);
CREATE INDEX IF NOT EXISTS idx_sessions_expires     ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_devices_user         ON devices(user_id);
CREATE INDEX IF NOT EXISTS idx_events_created       ON security_events(created_at);
CREATE INDEX IF NOT EXISTS idx_events_session       ON security_events(session_id);
CREATE INDEX IF NOT EXISTS idx_events_type          ON security_events(event_type);
CREATE INDEX IF NOT EXISTS idx_incidents_status     ON incidents(status);
CREATE INDEX IF NOT EXISTS idx_incidents_created    ON incidents(created_at);
CREATE INDEX IF NOT EXISTS idx_nonces_expires       ON used_nonces(expires_at);
CREATE INDEX IF NOT EXISTS idx_challenges_expires   ON verification_challenges(expires_at);
CREATE INDEX IF NOT EXISTS idx_login_created        ON login_activity(created_at);
"""


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        conn = sqlite3.connect(current_app.config["DATABASE"], timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        g.db = conn
    return g.db


def close_db(_exc=None) -> None:
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db() -> None:
    """Create all tables/indexes and seed default settings (safe to run repeatedly)."""
    db = get_db()
    db.executescript(SCHEMA)
    extension_columns = {row["name"] for row in db.execute("PRAGMA table_info(extension_clients)")}
    if "device_id" not in extension_columns:
        db.execute("ALTER TABLE extension_clients ADD COLUMN device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL")
        db.commit()
    db.execute("CREATE INDEX IF NOT EXISTS idx_extclients_device ON extension_clients(device_id)")
    now = ts()
    for key, spec in SETTINGS_SPEC.items():
        db.execute(
            "INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES (?, ?, ?)",
            (key, str(spec["default"]), now),
        )
    db.commit()


def init_app(app) -> None:
    app.teardown_appcontext(close_db)
    with app.app_context():
        init_db()


# ------------------------------------------------------------------ query helpers
def db_all(sql: str, args=()) -> list[sqlite3.Row]:
    return get_db().execute(sql, args).fetchall()  # fetchall: never leave a read cursor open


def db_one(sql: str, args=()):
    rows = get_db().execute(sql, args).fetchall()
    return rows[0] if rows else None


def db_exec(sql: str, args=()) -> int:
    """Run a write statement and commit immediately. Returns lastrowid."""
    db = get_db()
    cur = db.execute(sql, args)
    db.commit()
    return cur.lastrowid


def db_count(sql: str, args=()) -> int:
    row = db_one(sql, args)
    return int(row[0]) if row else 0


# ----------------------------------------------------------------------- settings
def get_setting(key: str) -> int:
    spec = SETTINGS_SPEC[key]
    row = db_one("SELECT value FROM settings WHERE key = ?", (key,))
    try:
        return int(row["value"]) if row else int(spec["default"])
    except (TypeError, ValueError):
        return int(spec["default"])


def get_all_settings() -> dict:
    return {key: get_setting(key) for key in SETTINGS_SPEC}
