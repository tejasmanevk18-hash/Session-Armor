import logging
import os
import subprocess
import sys
from pathlib import Path

import pytest


def test_postgres_schema_parser_ignores_comments_and_separator_text():
    from database import APPLICATION_TABLE_NAMES, SCHEMA, _postgres_schema_statements

    statements = _postgres_schema_statements(SCHEMA)

    assert statements
    assert all(statement.lstrip().upper().startswith(("CREATE", "ALTER", "INSERT", "UPDATE", "DELETE"))
               for statement in statements)
    assert not any("no existing table is altered" in statement.lower() for statement in statements)
    assert any(statement.lstrip().upper().startswith("CREATE TABLE") and "users" in statement.lower()
               for statement in statements)
    assert any(statement.lstrip().upper().startswith("CREATE TABLE") and "password_reset_requests" in statement.lower()
               for statement in statements)
    assert any(statement.lstrip().upper().startswith("CREATE INDEX") for statement in statements)
    assert len(APPLICATION_TABLE_NAMES) == 16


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


def test_postgres_startup_logging(monkeypatch, caplog):
    from flask import Flask

    import database

    app = Flask(__name__)
    app.config.update(DATABASE_URL="postgresql://example.invalid/session_armor")
    db = _StartupDatabase(
        table_rows=[(name,) for name in database.APPLICATION_TABLE_NAMES],
        first=(1,),
    )
    monkeypatch.setattr(database, "init_db", lambda: None)
    monkeypatch.setattr(database, "get_db", lambda: db)
    caplog.set_level(logging.INFO)

    database.init_app(app)

    assert "Database backend selected: PostgreSQL" in caplog.text
    assert "PostgreSQL connection successful" in caplog.text
    assert "Application tables found: 16" in caplog.text
    assert "SELECT 1" in db.sql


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

    with pytest.raises(RuntimeError, match="sslmode=require"):
        database.validate_database_url("postgresql://user:password@host/defaultdb")


def test_database_url_requires_defaultdb():
    import database

    with pytest.raises(RuntimeError, match="defaultdb"):
        database.validate_database_url(
            "postgresql://user:password@host/otherdb?sslmode=require"
        )


def test_local_env_file_declares_database_url():
    from dotenv import dotenv_values

    values = dotenv_values(Path(__file__).resolve().parents[1] / ".env")
    assert "SA_DATABASE_URL" in values


def test_config_reads_sa_database_url_from_environment():
    root = Path(__file__).resolve().parents[1]
    url = "postgresql://example.invalid/defaultdb?sslmode=require"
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
    app.config.update(DATABASE_URL="postgresql://user:password@host/database")

    def fail():
        raise RuntimeError("postgresql://user:password@host/database")

    monkeypatch.setattr(database, "init_db", fail)
    caplog.set_level(logging.ERROR)

    with pytest.raises(RuntimeError):
        database.init_app(app)

    assert "Database initialization failed for PostgreSQL (RuntimeError)" in caplog.text
    assert "user" not in caplog.text
    assert "password" not in caplog.text
    assert "postgresql://" not in caplog.text


def test_create_app_uses_sa_database_url(monkeypatch):
    from app import create_app

    import database

    monkeypatch.setattr(database, "init_app", lambda app: None)
    url = "postgresql://example.invalid/defaultdb?sslmode=require"
    application = create_app({"DATABASE_URL": url, "TESTING": False})

    assert application.config["DATABASE_URL"] == url


@pytest.mark.skipif(
    not os.environ.get("SA_TEST_DATABASE_URL"),
    reason="SA_TEST_DATABASE_URL is not configured",
)
def test_postgres_schema_and_helpers(tmp_path):
    from app import create_app
    from database import db_count, db_one, db_exec, get_db, is_postgres

    application = create_app({
        "DATABASE_URL": os.environ["SA_TEST_DATABASE_URL"],
        "DATABASE": str(tmp_path / "must-not-be-created.db"),
        "TESTING": True,
        "SECRET_KEY": "p" * 48,
        "COOKIE_SECURE": False,
    })
    with application.app_context():
        assert is_postgres()
        assert db_count("SELECT COUNT(*) FROM users") >= 0
        assert db_one("SELECT COUNT(*) AS n FROM settings")["n"] >= 0
        assert get_db().execute("SELECT 1").fetchone()[0] == 1

    assert not (tmp_path / "must-not-be-created.db").exists()
