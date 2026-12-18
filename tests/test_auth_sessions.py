"""Registration, login, session creation / expiry / revocation, protected routes, CSRF."""
import re

from conftest import PASSWORD, api, db_count, db_row, db_run, login, make_user, page_csrf, register


# ------------------------------------------------------------------ registration
def test_registration_creates_user_with_hashed_password(app, client):
    assert register(client, "alice").status_code == 302
    row = db_row(app, "SELECT * FROM users WHERE username='alice'")
    assert row["role"] == "admin"  # the first account administers the system
    assert PASSWORD not in row["password_hash"] and row["password_hash"].count("$") >= 2


def test_second_user_is_standard_user(app, admin):
    make_user(app, "bob")
    assert db_row(app, "SELECT role FROM users WHERE username='bob'")["role"] == "user"


def test_registration_rejects_weak_password_and_bad_input(client):
    assert register(client, "carol", password="short").status_code == 400
    assert register(client, "x", password=PASSWORD).status_code == 400          # username too short
    assert register(client, "dave", password=PASSWORD, email="not-an-email").status_code == 400


def test_registration_rejects_duplicates(client):
    assert register(client, "alice").status_code == 302
    assert register(client, "alice", email="other@example.com").status_code == 400
    assert register(client, "alice2", email="alice@example.com").status_code == 400


def test_registration_requires_csrf(client):
    r = client.post("/register", data={"username": "eve", "email": "e@e.com", "password": PASSWORD,
                                       "confirm_password": PASSWORD})
    assert r.status_code == 400


# ------------------------------------------------------------------------ login
def test_login_success_sets_hardened_cookie(app, client):
    register(client)
    r = login(client)
    assert r.status_code == 302
    cookie = r.headers["Set-Cookie"]
    assert "sa_session=" in cookie and "HttpOnly" in cookie and "SameSite=Strict" in cookie
    assert db_count(app, "SELECT COUNT(*) FROM login_activity WHERE success=1") == 1


def test_login_failure_is_generic_and_logged(app, client):
    register(client)
    wrong = login(client, "alice", "Wrong!Password1")
    unknown = login(client, "nobody", "Wrong!Password1")
    assert wrong.status_code == unknown.status_code == 401
    assert b"Invalid username or password" in wrong.data
    assert db_count(app, "SELECT COUNT(*) FROM login_activity WHERE success=0") == 2


def test_account_lockout_after_repeated_failures(app, client):
    register(client)
    for _ in range(5):
        login(client, "alice", "Wrong!Password1")
    assert login(client, "alice", PASSWORD).status_code == 401  # correct password refused while locked
    assert db_row(app, "SELECT locked_until FROM users WHERE username='alice'")["locked_until"]


# ------------------------------------------------------------- session creation
def test_session_stored_as_verifier_not_secret(app, client):
    register(client)
    token = login(client).headers["Set-Cookie"].split("sa_session=")[1].split(";")[0]
    public_id, secret = token.split(".")
    row = db_row(app, "SELECT * FROM sessions")
    assert row["public_id"] == public_id and row["status"] == "active"
    assert secret not in row["secret_hash"] and secret not in str(tuple(row))   # raw secret is never stored
    assert len(row["secret_hash"]) == 64


def test_session_identifier_rotates_on_login(app, client):
    register(client)
    t1 = login(client).headers["Set-Cookie"].split("sa_session=")[1].split(";")[0]
    # Logging in again while holding a session issues a brand-new id and retires the old one.
    c = client
    t2 = c.post("/logout", data={"csrf_token": page_csrf(c, "/profile")}).status_code
    t3 = login(c).headers["Set-Cookie"].split("sa_session=")[1].split(";")[0]
    assert t1.split(".")[0] != t3.split(".")[0]
    assert db_count(app, "SELECT COUNT(*) FROM sessions WHERE status='active'") == 1


def test_fixation_attempt_with_unknown_cookie_is_ignored(app, client):
    register(client)
    client.set_cookie("sa_session", "attackerchosen.value")
    r = login(client)
    assert r.status_code == 302
    new_token = r.headers["Set-Cookie"].split("sa_session=")[1].split(";")[0]
    assert not new_token.startswith("attackerchosen")


# --------------------------------------------------------------- protected routes
def test_protected_pages_redirect_when_anonymous(client):
    for path in ("/", "/sessions", "/devices", "/lab", "/incidents", "/events", "/reports", "/settings", "/profile"):
        r = client.get(path)
        assert r.status_code == 302 and "/login" in r.headers["Location"], path


def test_protected_api_returns_401_when_anonymous(client):
    for method, url in (("get", "/api/devices"), ("post", "/api/simulations/run-all"), ("get", "/api/dashboard/stats")):
        r = getattr(client, method)(url, headers={"X-CSRF-Token": "x"})
        assert r.status_code in (400, 401), url
    assert client.get("/api/devices").status_code == 401


def test_state_changing_request_without_csrf_is_rejected(admin):
    assert admin.post("/api/sessions/revoke-others", json={}).status_code == 400
    assert admin.post("/api/sessions/revoke-others", json={}, headers={"X-CSRF-Token": "wrong"}).status_code == 400


# ------------------------------------------------------------ expiration
def test_expired_session_is_rejected_and_marked(app, admin):
    assert admin.get("/").status_code == 200
    db_run(app, "UPDATE sessions SET expires_at='2000-01-01 00:00:00'")
    r = admin.get("/")
    assert r.status_code == 302 and "/login" in r.headers["Location"]
    assert db_row(app, "SELECT status FROM sessions")["status"] == "expired"
    assert db_count(app, "SELECT COUNT(*) FROM security_events WHERE event_type='SESSION_EXPIRED'") == 1


def test_idle_timeout_expires_session(app, admin):
    db_run(app, "UPDATE sessions SET last_activity='2000-01-01 00:00:00'")
    assert admin.get("/api/devices").status_code == 401
    assert db_count(app, "SELECT COUNT(*) FROM security_events WHERE event_type='SESSION_IDLE_TIMEOUT'") == 1


# ------------------------------------------------------------- revocation
def test_logout_revokes_session_server_side(app, admin):
    stolen = admin.get_cookie("sa_session").value
    assert admin.post("/logout", data={"csrf_token": page_csrf(admin, "/profile")}).status_code == 302
    attacker = app.test_client()
    attacker.set_cookie("sa_session", stolen)
    assert attacker.get("/api/devices").status_code == 401   # the old cookie is dead
    assert db_row(app, "SELECT status FROM sessions")["status"] == "revoked"


def test_admin_revokes_another_users_session(app, admin, second_user):
    bob_sid = db_row(app, "SELECT s.id FROM sessions s JOIN users u ON u.id=s.user_id WHERE u.username='bob'")["id"]
    stolen = second_user.get_cookie("sa_session").value
    r = api(admin, "post", f"/api/sessions/{bob_sid}/revoke")
    assert r.status_code == 200 and r.get_json()["ok"]
    assert second_user.get("/api/devices").status_code == 401
    # Reusing the revoked cookie is a recorded high-severity incident.
    thief = app.test_client()
    thief.set_cookie("sa_session", stolen)
    assert thief.get("/api/devices").status_code == 401
    inc = db_row(app, "SELECT * FROM incidents WHERE incident_type='Revoked session reuse'")
    assert inc and inc["severity"] == "high"


def test_user_cannot_revoke_someone_elses_session(app, admin, second_user):
    alice_sid = db_row(app, "SELECT s.id FROM sessions s JOIN users u ON u.id=s.user_id WHERE u.username='alice'")["id"]
    assert api(second_user, "post", f"/api/sessions/{alice_sid}/revoke").status_code == 404
    assert admin.get("/api/devices").status_code == 200  # alice is unaffected


def test_forged_cookie_secret_is_rejected_and_flagged(app, admin):
    public_id = admin.get_cookie("sa_session").value.split(".")[0]
    forger = app.test_client()
    forger.set_cookie("sa_session", f"{public_id}.{'A' * 43}")
    assert forger.get("/api/devices").status_code == 401
    assert db_row(app, "SELECT * FROM incidents WHERE incident_type='Forged session cookie'")


def test_non_admin_cannot_review_incidents_or_change_settings(app, admin, second_user):
    from security.detection_engine import record_security_event
    with app.app_context():
        record_security_event("SESSION_REVOKED_REUSE", user_id=2, session_id=None, detail="seed")
    inc_id = db_row(app, "SELECT id FROM incidents")["id"]
    assert api(second_user, "post", f"/api/incidents/{inc_id}/review").status_code == 403
    r = second_user.post("/settings", data={"csrf_token": page_csrf(second_user, "/settings"), "idle_timeout_minutes": "1"})
    assert r.status_code == 302
    assert db_row(app, "SELECT value FROM settings WHERE key='idle_timeout_minutes'")["value"] == "30"
    assert api(admin, "post", f"/api/incidents/{inc_id}/review").get_json()["ok"]
    assert db_row(app, "SELECT status FROM incidents WHERE id=?", (inc_id,))["status"] == "reviewed"


def test_database_schema_and_foreign_keys(app):
    import sqlite3
    con = sqlite3.connect(app.config["TEST_DATABASE"])
    names = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    for t in ("users", "sessions", "devices", "security_events", "incidents", "verification_challenges",
              "used_nonces", "simulation_results"):
        assert t in names
    assert con.execute("PRAGMA foreign_key_list(sessions)").fetchall()
    with app.app_context():
        from database import get_db
        assert get_db().execute("PRAGMA foreign_keys").fetchone()[0] == 1


# ------------------------------------------------- redesigned sign-in / sign-up pages
def _signup(client, name="Tejas Mane", email="tejas.mane@example.com", password=PASSWORD, confirm=None):
    """Post the NEW sign-up form: full name + email + passwords, no username field."""
    return client.post("/register", data={"csrf_token": page_csrf(client, "/register"), "display_name": name,
                                          "email": email, "password": password,
                                          "confirm_password": confirm if confirm is not None else password})


def test_signup_without_username_derives_one_from_email(app, client):
    assert _signup(client).status_code == 302
    row = db_row(app, "SELECT * FROM users")
    assert row["username"] == "tejas.mane" and row["display_name"] == "Tejas Mane"
    # signing in with the email (what the new login form asks for) works
    assert login(client, "tejas.mane@example.com").status_code == 302


def test_derived_usernames_stay_unique(app):
    names = []
    for i, email in enumerate(["sam@one.com", "sam@two.com", "sam@three.com"]):
        c = app.test_client()
        assert _signup(c, name=f"Sam {i}", email=email).status_code == 302
    names = [r[0] for r in __import__("sqlite3").connect(app.config["TEST_DATABASE"]).execute("SELECT username FROM users ORDER BY id")]
    assert names == ["sam", "sam2", "sam3"]


def test_signup_validation_messages(client):
    r = _signup(client, name="", email="bad", password="short", confirm="different")
    html = r.get_data(as_text=True)
    assert r.status_code == 400
    for text in ("Enter your full name.", "Enter a valid email address.", "Use at least 8 characters.",
                 "Passwords do not match."):
        assert text in html
    assert 'name="display_name"' in html and 'name="username"' not in html   # no username field in the new form


def test_remember_me_controls_cookie_persistence(app):
    def cookie_for(remember):
        c = app.test_client()
        _signup(c, email=f"r{remember}@example.com") if remember is not None else None
        data = {"csrf_token": page_csrf(c, "/login"), "username": f"r{remember}@example.com", "password": PASSWORD}
        if remember:
            data["remember"] = "1"
        return c.post("/login", data=data).headers["Set-Cookie"]
    assert "Expires=" in cookie_for(True)          # persistent: survives closing the browser
    assert "Expires=" not in cookie_for(False)     # browser-session cookie
    assert "HttpOnly" in cookie_for(False)


def test_health_endpoint_and_forgot_password_page(client):
    r = client.get("/api/health")
    assert r.status_code == 200 and r.get_json() == {"ok": True, "status": "online"}
    page = client.get("/forgot-password")
    assert page.status_code == 200 and b"Reset your password" in page.data and b"Back to Sign In" in page.data
    assert b'name="email"' in page.data and b'type="email"' in page.data


def test_forgot_password_post_validates_email_and_uses_generic_delivery_response(app, client):
    bad = client.post("/forgot-password", data={
        "csrf_token": page_csrf(client, "/forgot-password"),
        "email": "not-an-email",
    })
    assert bad.status_code == 400
    assert b"Enter a valid email address." in bad.data

    valid = client.post("/forgot-password", data={
        "csrf_token": page_csrf(client, "/forgot-password"),
        "email": "person@example.com",
    })
    assert valid.status_code == 200
    assert b"If the address belongs to an active account" in valid.data
    assert b'name="otp"' not in valid.data
    assert b"Email-based password recovery is not configured" not in valid.data


def test_forgot_password_link_is_only_on_login_and_not_authenticated_pages(app, admin):
    anonymous = app.test_client()
    login_page = anonymous.get("/login").get_data(as_text=True)
    assert 'href="/forgot-password"' in login_page

    for path in ("/", "/sessions", "/history", "/devices", "/lab", "/threats", "/incidents", "/events",
                 "/reports", "/settings", "/profile"):
        page = admin.get(path).get_data(as_text=True)
        assert "Forgot Password?" not in page, path


def test_login_page_has_concise_copy_and_password_toggle(client):
    html = client.get("/login").get_data(as_text=True)
    for text in ("Protect your", "browser sessions.", "Service:", "Checking", "Welcome back", "Email Address",
                 "Remember Me", "Forgot Password?", "Sign In", "Sign Up", 'data-toggle-password="password"',
                 'aria-pressed="false"'):
        assert text in html, text
    assert "Suspicious Activity" not in html and "Session Safe" not in html
    assert "images/logo.svg" in html and "images/hero-shield.svg" in html


def test_logo_and_favicon_are_on_every_page(app, admin):
    from conftest import api
    for path in ("/", "/sessions", "/history", "/devices", "/lab", "/threats", "/incidents", "/events",
                 "/reports", "/settings", "/profile"):
        html = admin.get(path).get_data(as_text=True)
        assert "images/logo.svg" in html and "images/favicon.svg" in html and "SessionArmor - Session Hijacking Defense System" in html, path
    anon = app.test_client()
    for path in ("/login", "/register", "/forgot-password", "/nope"):
        html = anon.get(path).get_data(as_text=True)
        assert "images/logo.svg" in html and "images/favicon.svg" in html, path
    for asset in ("logo.svg", "favicon.svg", "favicon-32.png", "apple-touch-icon.png", "logo-512.png", "hero-shield.svg"):
        assert anon.get(f"/static/images/{asset}").status_code == 200, asset
    for asset in ("vendor/bootstrap/bootstrap.min.css", "vendor/bootstrap/bootstrap.bundle.min.js",
                  "vendor/bootstrap-icons/font/bootstrap-icons.min.css",
                  "vendor/bootstrap-icons/font/fonts/bootstrap-icons.woff2",
                  "vendor/chart.js/chart.umd.js"):
        assert anon.get(f"/static/{asset}").status_code == 200, asset
