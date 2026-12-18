"""
Database access layer for Session Armor.

MySQL is the runtime backend. SA_DATABASE_URL is the single connection
setting. SQLite is retained only for the pytest configuration.
"""
import re
import sqlite3
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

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

APPLICATION_TABLE_NAMES = frozenset(
    re.findall(r"CREATE TABLE IF NOT EXISTS\s+([A-Za-z_][A-Za-z0-9_]*)", SCHEMA, re.IGNORECASE)
)

# Mobile tables are intentionally separate from the core schema so existing MySQL deployments
# remain running until the additive mobile migration is applied explicitly.
MOBILE_SCHEMA = """
CREATE TABLE IF NOT EXISTS mobile_credentials (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    credential_uid TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    access_token_hash TEXT NOT NULL UNIQUE,
    refresh_token_hash TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    last_seen_at TEXT,
    revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS mobile_pairing_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_uid TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL UNIQUE,
    public_key TEXT,
    device_name TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT
);

CREATE TABLE IF NOT EXISTS mobile_protection_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    status TEXT NOT NULL DEFAULT 'disconnected',
    tunnel_status TEXT NOT NULL DEFAULT 'off',
    connected_at TEXT,
    last_heartbeat_at TEXT,
    disconnected_at TEXT,
    disconnect_reason TEXT
);

CREATE TABLE IF NOT EXISTS mobile_incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_uid TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    incident_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    destination_host TEXT,
    detail TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mobile_tunnel_peers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id INTEGER REFERENCES devices(id) ON DELETE CASCADE,
    public_key TEXT NOT NULL,
    private_key_encrypted TEXT,
    endpoint TEXT,
    assigned_address TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL,
    revoked_at TEXT,
    UNIQUE(user_id, device_id)
);
"""


class DatabaseRow(Mapping[str, Any]):
    """PyMySQL row with mapping and positional access."""

    __slots__ = ("_names", "_values")

    def __init__(self, names: tuple[str, ...], values: Iterable[Any]):
        self._names = names
        self._values = tuple(values)

    def __getitem__(self, key):
        if isinstance(key, int):
            return self._values[key]
        try:
            return self._values[self._names.index(key)]
        except ValueError as exc:
            raise KeyError(key) from exc

    def __iter__(self):
        return iter(self._names)

    def __len__(self):
        return len(self._names)

    def keys(self):
        return self._names


class PyMySQLCursor:
    def __init__(self, cursor):
        self._cursor = cursor
        self.rowcount = cursor.rowcount

    def execute(self, sql: str, args=()):
        # BEGIN IMMEDIATE is SQLite-only; MySQL uses START TRANSACTION.
        if sql.strip().upper() == "BEGIN IMMEDIATE":
            sql = "START TRANSACTION"
        self._cursor.execute(sql.replace("?", "%s"), args or ())
        self.rowcount = self._cursor.rowcount
        self.lastrowid = self._cursor.lastrowid
        return self

    def _rows(self, rows):
        names = tuple(column[0] for column in (self._cursor.description or []))
        return [DatabaseRow(names, row) for row in rows]

    def fetchone(self):
        row = self._cursor.fetchone()
        if row is None:
            return None
        names = tuple(column[0] for column in (self._cursor.description or []))
        return DatabaseRow(names, row)

    def fetchall(self):
        return self._rows(self._cursor.fetchall())


class PyMySQLConnection:
    def __init__(self, connection):
        self._connection = connection

    def execute(self, sql: str, args=()):
        cursor = self._connection.cursor()
        wrapper = PyMySQLCursor(cursor)
        wrapper.execute(sql, args)
        return wrapper

    def commit(self):
        self._connection.commit()

    def rollback(self):
        self._connection.rollback()

    def close(self):
        self._connection.close()


def is_mysql() -> bool:
    return bool(current_app.config.get("DATABASE_URL"))


def settings_key_column() -> str:
    return "`key`" if is_mysql() else "key"


def validate_database_url(database_url: str) -> str:
    """Reject missing, non-MySQL, non-SSL, or wrong-database URLs."""
    if not database_url:
        raise RuntimeError("SA_DATABASE_URL is required")
    parsed = urlsplit(database_url)
    if parsed.scheme.lower() not in {"mysql", "mysql+pymysql"}:
        raise RuntimeError("SA_DATABASE_URL must use a MySQL URL")
    if parsed.path.strip("/") != "defaultdb":
        raise RuntimeError("SA_DATABASE_URL must target the defaultdb database")
    query = {key.lower(): value[-1].lower() for key, value in parse_qs(parsed.query).items()}
    ssl_mode = query.get("ssl-mode", query.get("sslmode", ""))
    if ssl_mode not in {"required", "require", "true", "1"}:
        raise RuntimeError("SA_DATABASE_URL must enable SSL")
    return database_url


def for_update(sql: str) -> str:
    """Add MySQL row locking while leaving test SQLite SQL valid."""
    return f"{sql} FOR UPDATE" if is_mysql() else sql


def is_unique_violation(exc: BaseException) -> bool:
    if isinstance(exc, sqlite3.IntegrityError):
        return True
    try:
        import pymysql.err
        return isinstance(exc, pymysql.err.IntegrityError) and getattr(exc, "args", (None,))[0] == 1062
    except (ImportError, AttributeError):
        return False


def _mysql_connection_parameters(database_url: str) -> dict:
    validate_database_url(database_url)
    parsed = urlsplit(database_url)
    return {
        "host": parsed.hostname,
        "port": parsed.port or 3306,
        "user": unquote(parsed.username or ""),
        "password": unquote(parsed.password or ""),
        "database": parsed.path.strip("/"),
        "charset": "utf8mb4",
        "connect_timeout": int(current_app.config.get("DATABASE_CONNECT_TIMEOUT", 10)),
        "ssl": {"check_hostname": True},
    }


def get_db():
    if "db" not in g:
        database_url = current_app.config.get("DATABASE_URL")
        if database_url:
            try:
                import pymysql
                conn = pymysql.connect(**_mysql_connection_parameters(database_url))
            except ImportError as exc:
                raise RuntimeError("PyMySQL is required when SA_DATABASE_URL is configured") from exc
            g.db = PyMySQLConnection(conn)
            g.db_backend = "mysql"
        elif (current_app.config.get("ENVIRONMENT") == "testing"
              and current_app.config.get("TEST_DATABASE")):
            conn = sqlite3.connect(current_app.config["TEST_DATABASE"], timeout=15)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            g.db = conn
            g.db_backend = "sqlite"
        else:
            raise RuntimeError("SA_DATABASE_URL is required")
    return g.db


def close_db(_exc=None) -> None:
    conn = g.pop("db", None)
    g.pop("db_backend", None)
    if conn is not None:
        conn.close()


def init_db() -> None:
    """Create all tables/indexes and seed default settings (safe to run repeatedly)."""
    db = get_db()
    if is_mysql():
        database_row = db.execute("SELECT DATABASE()").fetchone()
        database_name = database_row[0] if database_row is not None else None
        rows = db.execute(
            "SELECT table_name FROM information_schema.tables "
            "WHERE table_schema = DATABASE()"
        ).fetchall()
        found_names = sorted({str(row[0]) for row in rows})
        missing_names = sorted(APPLICATION_TABLE_NAMES - set(found_names))
        if missing_names:
            raise RuntimeError(
                "Required application tables are missing. "
                f"Current database: {database_name if database_name is not None else '<none>'}. "
                f"Missing tables: {missing_names}. "
                f"Tables found: {found_names}"
            )
    elif (current_app.config.get("ENVIRONMENT") == "testing"
          and current_app.config.get("TEST_DATABASE")):
        db.executescript(SCHEMA)
        db.executescript(MOBILE_SCHEMA)
        device_columns = {row["name"] for row in db.execute("PRAGMA table_info(devices)")}
        for name, declaration in (
            ("platform", "TEXT NOT NULL DEFAULT 'browser'"),
            ("device_type", "TEXT NOT NULL DEFAULT 'chrome'"),
            ("last_connection_at", "TEXT"),
        ):
            if name not in device_columns:
                db.execute(f"ALTER TABLE devices ADD COLUMN {name} {declaration}")
        extension_columns = {row["name"] for row in db.execute("PRAGMA table_info(extension_clients)")}
        if "device_id" not in extension_columns:
            db.execute(
                "ALTER TABLE extension_clients ADD COLUMN device_id "
                "INTEGER REFERENCES devices(id) ON DELETE SET NULL"
            )
        db.execute("CREATE INDEX IF NOT EXISTS idx_extclients_device ON extension_clients(device_id)")
    else:
        raise RuntimeError("SA_DATABASE_URL is required")

    now = ts()
    settings_insert = (
        f"INSERT IGNORE INTO settings ({settings_key_column()}, value, updated_at) VALUES (?, ?, ?)"
        if is_mysql()
        else f"INSERT OR IGNORE INTO settings ({settings_key_column()}, value, updated_at) VALUES (?, ?, ?)"
    )
    for key, spec in SETTINGS_SPEC.items():
        db.execute(
            settings_insert,
            (key, str(spec["default"]), now),
        )
    db.commit()


def _log_database_startup(app) -> None:
    """Verify the initialized backend and report only non-sensitive status."""
    db = get_db()
    backend = "MySQL" if app.config.get("DATABASE_URL") else "SQLite"
    app.logger.info("Database backend selected: %s", backend)

    if backend == "MySQL":
        row = db.execute("SELECT 1").fetchone()
        if row is None or row[0] != 1:
            raise RuntimeError("MySQL connection verification returned no result")
        app.logger.info("MySQL connection successful")
        rows = db.execute(
            "SELECT table_name FROM information_schema.tables "
            "WHERE table_schema = DATABASE()"
        ).fetchall()
    elif (app.config.get("ENVIRONMENT") == "testing"
          and app.config.get("TEST_DATABASE")):
        rows = db.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
    else:
        raise RuntimeError("SA_DATABASE_URL is required")

    found = {row[0] for row in rows}
    table_count = len(found & APPLICATION_TABLE_NAMES)
    app.logger.info("Application tables found: %d", table_count)


def init_app(app) -> None:
    app.teardown_appcontext(close_db)
    backend = "MySQL" if app.config.get("DATABASE_URL") else "SQLite"
    try:
        with app.app_context():
            init_db()
            _log_database_startup(app)
    except Exception as exc:
        app.logger.error(
            "Database initialization failed for %s (%s). "
            "Check database configuration and connectivity.",
            backend,
            type(exc).__name__,
        )
        raise


# ------------------------------------------------------------------ query helpers
def db_all(sql: str, args=()) -> list:
    return get_db().execute(sql, args).fetchall()


def db_one(sql: str, args=()):
    rows = get_db().execute(sql, args).fetchall()
    return rows[0] if rows else None


def db_exec(sql: str, args=()) -> int:
    """Run a write statement and commit immediately."""
    db = get_db()
    statement = sql.strip()
    is_insert = statement.upper().startswith("INSERT ")
    cur = db.execute(statement, args)
    if is_insert:
        db.commit()
        return getattr(cur, "lastrowid", 0)
    db.commit()
    return getattr(cur, "rowcount", 0)


def db_count(sql: str, args=()) -> int:
    row = db_one(sql, args)
    return int(row[0]) if row else 0


# ----------------------------------------------------------------------- settings
def get_setting(key: str) -> int:
    spec = SETTINGS_SPEC[key]
    row = db_one(
        f"SELECT value FROM settings WHERE {settings_key_column()} = ?",
        (key,),
    )
    try:
        return int(row["value"]) if row else int(spec["default"])
    except (TypeError, ValueError):
        return int(spec["default"])


def get_all_settings() -> dict:
    return {key: get_setting(key) for key in SETTINGS_SPEC}
