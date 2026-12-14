"""Shared pytest fixtures. Runtime PostgreSQL is tested separately; tests use isolated SQLite."""
import os
import re
import sys
import tempfile
from pathlib import Path

# Make the project root importable and point the module-level `app` at a throw-away DB.
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("SA_TEST_DATABASE", str(Path(tempfile.mkdtemp()) / "import.db"))
os.environ.setdefault("SA_SECRET_KEY", "t" * 48)
os.environ["SA_ENV"] = "testing"
os.environ["SA_DATABASE_URL"] = ""

import pytest  # noqa: E402

from app import create_app  # noqa: E402

PASSWORD = "Str0ng!Passw0rd"


@pytest.fixture()
def app(tmp_path):
    application = create_app({"TEST_DATABASE": str(tmp_path / "test.db"), "TESTING": True,
                              "SECRET_KEY": "k" * 48, "COOKIE_SECURE": False})
    yield application


@pytest.fixture()
def client(app):
    return app.test_client()


def page_csrf(client, path="/login") -> str:
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="csrf-token" content="([^"]+)"', html).group(1)


def register(client, username="alice", password=PASSWORD, email=None, follow=False):
    return client.post("/register", data={
        "csrf_token": page_csrf(client, "/register"), "username": username,
        "email": email or f"{username}@example.com", "display_name": username.title(),
        "password": password, "confirm_password": password}, follow_redirects=follow)


def login(client, username="alice", password=PASSWORD):
    return client.post("/login", data={"csrf_token": page_csrf(client, "/login"),
                                       "username": username, "password": password})


def make_user(app, username="alice"):
    """Register + log in a fresh client. The first user created in a DB becomes the administrator."""
    c = app.test_client()
    assert register(c, username).status_code == 302
    assert login(c, username).status_code == 302
    return c


def api(client, method, url, json=None, headers=None):
    """JSON API call carrying the signed-in user's CSRF token."""
    h = {"X-CSRF-Token": page_csrf(client, "/profile")}
    h.update(headers or {})
    return getattr(client, method)(url, json=json if json is not None else {}, headers=h)


@pytest.fixture()
def admin(app):
    return make_user(app, "alice")


@pytest.fixture()
def second_user(app, admin):
    return make_user(app, "bob")


def db_row(app, sql, args=()):
    with app.app_context():
        from database import get_db
        return get_db().execute(sql, args).fetchone()


def db_run(app, sql, args=()):
    with app.app_context():
        from database import get_db
        db = get_db()
        db.execute(sql, args)
        db.commit()


def db_count(app, sql, args=()):
    return db_row(app, sql, args)[0]


def bound_device(app, client):
    """Register a device with a real key pair and bind the session to it through the challenge flow."""
    from security.security_utils import challenge_message
    from security.simulations import Lab
    key = Lab.keypair()
    reg = api(client, "post", "/api/devices/register",
              {"name": "Test PC", "browser": "pytest", "public_key": Lab.public_b64(key), "password": PASSWORD})
    assert reg.status_code == 201, reg.get_json()
    uid = reg.get_json()["device"]["device_uid"]
    ch = api(client, "post", f"/api/devices/{uid}/challenge").get_json()
    sig = Lab.sign(key, challenge_message(ch["challenge_id"], ch["challenge"]))
    ok = api(client, "post", f"/api/devices/{uid}/verify", {"challenge_id": ch["challenge_id"], "signature": sig})
    assert ok.status_code == 200, ok.get_json()
    return key, uid


def signed_headers(key, uid, **kw):
    from security.simulations import Lab
    return Lab.__new__(Lab).proof(key, uid, **kw)
