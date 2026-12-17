import logging
import os
import subprocess
import sys
from pathlib import Path

import pytest


def test_mysql_application_table_names():
    from database import APPLICATION_TABLE_NAMES

    assert len(APPLICATION_TABLE_NAMES) == 16
    assert "users" in APPLICATION_TABLE_NAMES
    assert "password_reset_requests" in APPLICATION_TABLE_NAMES


def test_runtime_database_sources_do_not_use_postgresql():
    root = Path(__file__).resolve().parents[1]
    runtime_files = [
        root / "database.py",
        root / "app.py",
        root / "requirements.txt",
        root / "routes" / "auth.py",
        root / "routes" / "notifications.py",
    ]
    runtime_files.extend(path for path in (root / "security").glob("*.py"))
    runtime_text = "\n".join(path.read_text() for path in runtime_files).lower()
    assert "psycopg" not in runtime_text
    assert "postgresql" not in runtime_text
    assert "postgres" not in runtime_text


def test_get_db_uses_pymysql(monkeypatch):
    import sys
    import types
    from flask import Flask

    import database

    calls = {}

    class FakeConnection:
        def cursor(self):
            raise AssertionError("not used")

        def close(self):
            pass

    pymysql = types.ModuleType("pymysql")
    pymysql.connect = lambda **kwargs: calls.update(kwargs) or FakeConnection()
    monkeypatch.setitem(sys.modules, "pymysql", pymysql)

    app = Flask(__name__)
    app.config.update(
        DATABASE_URL="mysql://user:password@mysql.example:3306/defaultdb?ssl-mode=REQUIRED",
        DATABASE_CONNECT_TIMEOUT=7,
    )
    with app.app_context():
        database.get_db()

    assert calls["host"] == "mysql.example"
    assert calls["port"] == 3306
    assert calls["database"] == "defaultdb"
    assert calls["ssl"] == {"check_hostname": True}


def test_pymysql_cursor_exposes_lastrowid_without_returning():
    from database import PyMySQLCursor

    class UnderlyingCursor:
        rowcount = 1
        lastrowid = 4242
        description = None

        def execute(self, sql, args=()):
            assert "RETURNING" not in sql.upper()

    cursor = PyMySQLCursor(UnderlyingCursor())
    cursor.execute(
        "INSERT INTO devices (device_uid) VALUES (%s)",
        ("dev_test",),
    )

    assert cursor.lastrowid == 4242


class _StartupCursor:
    def __init__(self, rows=None, first=None):
        self._rows = rows or []
        self._first = first

    def fetchone(self):
        return self._first

    def fetchall(self):
        return self._rows


class _StartupDatabase:
    def __init__(self, table_rows, first=None):
        self.table_rows = table_rows
        self.first = first
        self.sql = []

    def execute(self, sql, args=()):
        self.sql.append(sql)
        if sql == "SELECT 1":
            return _StartupCursor(first=self.first)
        return _StartupCursor(rows=self.table_rows)


def test_mysql_startup_logging(monkeypatch, caplog):
    from flask import Flask

    import database

    app = Flask(__name__)
    app.config.update(DATABASE_URL="mysql://example.invalid/defaultdb?ssl-mode=REQUIRED")
    db = _StartupDatabase(
        table_rows=[(name,) for name in database.APPLICATION_TABLE_NAMES],
        first=(1,),
    )
    monkeypatch.setattr(database, "init_db", lambda: None)
    monkeypatch.setattr(database, "get_db", lambda: db)
    caplog.set_level(logging.INFO)

    database.init_app(app)

    assert "Database backend selected: MySQL" in caplog.text
    assert "MySQL connection successful" in caplog.text
    assert "Application tables found: 16" in caplog.text
    assert "SELECT 1" in db.sql


def test_mysql_settings_key_is_quoted(monkeypatch):
    from flask import Flask

    import database

    class Cursor:
        def __init__(self, rows=None, first=None):
            self._rows = rows or []
            self._first = first

        def fetchone(self):
            return self._first

        def fetchall(self):
            return self._rows

    class SettingsDatabase:
        def __init__(self):
            self.sql = []

        def execute(self, sql, args=()):
            self.sql.append(sql)
            if "information_schema.tables" in sql:
                return Cursor(rows=[(name,) for name in database.APPLICATION_TABLE_NAMES])
            if sql == "SELECT DATABASE()":
                return Cursor(first=("defaultdb",))
            return Cursor()

        def commit(self):
            pass

    app = Flask(__name__)
    app.config.update(DATABASE_URL="mysql://example.invalid/defaultdb?ssl-mode=REQUIRED")
    db = SettingsDatabase()
    monkeypatch.setattr(database, "get_db", lambda: db)

    with app.app_context():
        assert database.settings_key_column() == "`key`"
        database.init_db()

    insert_sql = [sql for sql in db.sql if "INSERT IGNORE INTO settings" in sql]
    assert insert_sql
    assert "INSERT IGNORE INTO settings (`key`, value, updated_at)" in insert_sql[0]


def test_sqlite_settings_key_is_not_backtick_quoted():
    from flask import Flask

    import database

    app = Flask(__name__)
    app.config.update(DATABASE_URL="")
    with app.app_context():
        assert database.settings_key_column() == "key"


def test_mysql_missing_tables_diagnostic(monkeypatch):
    from flask import Flask

    import database

    class Cursor:
        def __init__(self, first=None, rows=None):
            self._first = first
            self._rows = rows or []

        def fetchone(self):
            return self._first

        def fetchall(self):
            return self._rows

    class DiagnosticDatabase:
        def execute(self, sql, args=()):
            if sql == "SELECT DATABASE()":
                return Cursor(first=("defaultdb",))
            if "information_schema.tables" in sql:
                return Cursor(rows=[("users",), ("z_extra",), ("settings",)])
            raise AssertionError(f"Unexpected SQL: {sql}")

    app = Flask(__name__)
    app.config.update(DATABASE_URL="mysql://example.invalid/defaultdb?ssl-mode=REQUIRED")
    monkeypatch.setattr(database, "get_db", lambda: DiagnosticDatabase())

    with app.app_context():
        with pytest.raises(RuntimeError) as exc_info:
            database.init_db()

    message = str(exc_info.value)
    expected_missing = sorted(database.APPLICATION_TABLE_NAMES - {"users", "settings", "z_extra"})
    assert "Current database: defaultdb" in message
    assert f"Missing tables: {expected_missing}" in message
    assert "Tables found: ['settings', 'users', 'z_extra']" in message
    assert "mysql://" not in message
    assert "password=" not in message
    assert "@example.invalid" not in message


def test_runtime_without_database_url_is_rejected(monkeypatch, caplog):
    from flask import Flask

    import database

    app = Flask(__name__)
    app.config.update(DATABASE_URL="", TESTING=False)
    caplog.set_level(logging.ERROR)

    with app.app_context():
        with pytest.raises(RuntimeError, match="SA_DATABASE_URL is required"):
            database.get_db()

    assert "SA_DATABASE_URL" not in caplog.text


def test_database_url_requires_aiven_ssl():
    import database

    with pytest.raises(RuntimeError, match="enable SSL"):
        database.validate_database_url("mysql://user:password@host/defaultdb")


def test_database_url_requires_defaultdb():
    import database

    with pytest.raises(RuntimeError, match="defaultdb"):
        database.validate_database_url(
            "mysql://user:password@host/otherdb?ssl-mode=REQUIRED"
        )


def test_local_env_file_declares_database_url():
    from dotenv import dotenv_values

    values = dotenv_values(Path(__file__).resolve().parents[1] / ".env")
    assert "SA_DATABASE_URL" in values


def test_config_reads_sa_database_url_from_environment():
    root = Path(__file__).resolve().parents[1]
    url = "mysql://example.invalid/defaultdb?ssl-mode=REQUIRED"
    env = os.environ.copy()
    env["SA_DATABASE_URL"] = url
    result = subprocess.run(
        [sys.executable, "-c", "from config import Config; print(Config.DATABASE_URL)"],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert result.stdout.strip() == url


def test_database_startup_failure_logging_is_non_sensitive(monkeypatch, caplog):
    from flask import Flask

    import database

    app = Flask(__name__)
    app.config.update(DATABASE_URL="mysql://user:password@host/defaultdb?ssl-mode=REQUIRED")

    def fail():
        raise RuntimeError("mysql://user:password@host/defaultdb")

    monkeypatch.setattr(database, "init_db", fail)
    caplog.set_level(logging.ERROR)

    with pytest.raises(RuntimeError):
        database.init_app(app)

    assert "Database initialization failed for MySQL (RuntimeError)" in caplog.text
    assert "user" not in caplog.text
    assert "password" not in caplog.text
    assert "mysql://" not in caplog.text


def test_create_app_uses_sa_database_url(monkeypatch):
    from app import create_app

    import database

    monkeypatch.setattr(database, "init_app", lambda app: None)
    url = "mysql://example.invalid/defaultdb?ssl-mode=REQUIRED"
    application = create_app({"DATABASE_URL": url, "TESTING": False})

    assert application.config["DATABASE_URL"] == url


@pytest.mark.skipif(
    not os.environ.get("SA_TEST_MYSQL_URL"),
    reason="SA_TEST_MYSQL_URL is not configured",
)
def test_mysql_schema_and_helpers():
    from app import create_app
    from database import db_count, db_one, db_exec, get_db, is_mysql

    application = create_app({
        "DATABASE_URL": os.environ["SA_TEST_MYSQL_URL"],
        "TESTING": True,
        "SECRET_KEY": "p" * 48,
        "COOKIE_SECURE": False,
    })
    with application.app_context():
        assert is_mysql()
        assert db_count("SELECT COUNT(*) FROM users") >= 0
        assert db_one("SELECT COUNT(*) AS n FROM settings")["n"] >= 0
        assert get_db().execute("SELECT 1").fetchone()[0] == 1

