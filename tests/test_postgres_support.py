import os

import pytest


def test_postgres_schema_parser_ignores_comments_and_separator_text():
    from database import SCHEMA, _postgres_schema_statements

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


@pytest.mark.skipif(
    not os.environ.get("SA_TEST_DATABASE_URL"),
    reason="SA_TEST_DATABASE_URL is not configured",
)
def test_neon_postgres_schema_and_helpers(tmp_path):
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
