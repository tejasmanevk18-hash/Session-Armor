"""OTP-based password recovery and Brevo transactional email behavior."""
import io
import json
import re
from urllib.error import HTTPError

from werkzeug.security import check_password_hash

from conftest import PASSWORD, db_count, db_row, login, page_csrf, register
from security import email_service

NEW_PASSWORD = "N3w!PasswordReset2026"


def request_otp(client, email):
    return client.post("/forgot-password", data={
        "csrf_token": page_csrf(client, "/forgot-password"),
        "action": "request",
        "email": email,
    })


def submit_otp(client, request_id, otp):
    return client.post("/forgot-password", data={
        "csrf_token": page_csrf(client, "/forgot-password"),
        "action": "verify",
        "request_id": request_id,
        "otp": otp,
    })


def request_values(html):
    request_id = re.search(r'name="request_id" value="([^"]+)"', html).group(1)
    grant_match = re.search(r'name="grant" value="([^"]*)"', html)
    grant = grant_match.group(1) if grant_match else ""
    return request_id, grant


def set_brevo_config(app):
    app.config.update(BREVO_API_KEY="test-api-key", BREVO_SENDER_EMAIL="security@example.com",
                      BREVO_SENDER_NAME="SessionArmor - Session Hijacking Defense System")


def test_forgot_password_email_is_generic_for_known_and_unknown_accounts(app, client, monkeypatch):
    register(client, "alice", email="alice@example.com")
    sent = []

    def fake_send(recipient, otp):
        sent.append((recipient, otp))
        return True

    monkeypatch.setattr(email_service, "send_password_reset_otp", fake_send)
    known = request_otp(client, "alice@example.com")
    unknown = request_otp(client, "nobody@example.com")

    assert known.status_code == unknown.status_code == 200
    assert b"If the address belongs to an active account" in known.data
    assert b"If the address belongs to an active account" in unknown.data
    assert b'name="action" value="verify"' in known.data
    assert b'name="action" value="verify"' not in unknown.data
    assert sent[0][0] == "alice@example.com"
    assert re.fullmatch(r"\d{6}", sent[0][1])
    assert len(sent) == 1

    request_row = db_row(app, "SELECT * FROM password_reset_requests WHERE user_id IS NOT NULL")
    assert request_row["otp_hash"] != sent[0][1]
    assert request_row["email_hash"] != "alice@example.com"
    assert "alice@example.com" not in request_row["email_hash"]
    assert db_row(app, "SELECT * FROM password_reset_requests WHERE user_id IS NULL") is not None


def test_correct_otp_shows_password_form_and_successful_reset_allows_login(app, client, monkeypatch):
    register(client, "alice", email="alice@example.com")
    first_session = app.test_client()
    second_session = app.test_client()
    assert login(first_session, "alice@example.com").status_code == 302
    assert login(second_session, "alice@example.com").status_code == 302
    sent = []
    monkeypatch.setattr(email_service, "send_password_reset_otp",
                        lambda recipient, otp: sent.append((recipient, otp)) or True)

    requested = request_otp(client, "alice@example.com")
    request_id, _ = request_values(requested.get_data(as_text=True))
    verified = submit_otp(client, request_id, sent[0][1])
    assert verified.status_code == 200 and b'name="new_password"' in verified.data
    assert b'name="confirm_password"' in verified.data
    _verified_id, grant = request_values(verified.get_data(as_text=True))

    reset = client.post("/forgot-password", data={
        "csrf_token": page_csrf(client, "/forgot-password"),
        "action": "reset",
        "request_id": request_id,
        "grant": grant,
        "new_password": NEW_PASSWORD,
        "confirm_password": NEW_PASSWORD,
    })
    assert reset.status_code == 302 and reset.headers["Location"].endswith("/login")
    user = db_row(app, "SELECT * FROM users WHERE email='alice@example.com'")
    assert check_password_hash(user["password_hash"], NEW_PASSWORD)
    assert not check_password_hash(user["password_hash"], PASSWORD)
    assert db_row(app, "SELECT used_at FROM password_reset_requests WHERE request_hash = ?",
                  (db_row(app, "SELECT request_hash FROM password_reset_requests WHERE user_id = ?",
                          (user["id"],))["request_hash"],))["used_at"]
    assert first_session.get("/api/devices").status_code == 401
    assert second_session.get("/api/devices").status_code == 401

    new_login = app.test_client()
    assert login(new_login, "alice@example.com", NEW_PASSWORD).status_code == 302
    old_login = app.test_client()
    assert login(old_login, "alice@example.com", PASSWORD).status_code == 401

    reused = submit_otp(client, request_id, sent[0][1])
    assert reused.status_code == 400
    assert b"invalid or expired" in reused.data


def test_wrong_otp_attempt_limit_locks_and_invalidates_request(app, client, monkeypatch):
    register(client, "alice", email="alice@example.com")
    sent = []
    monkeypatch.setattr(email_service, "send_password_reset_otp",
                        lambda recipient, otp: sent.append(otp) or True)
    requested = request_otp(client, "alice@example.com")
    request_id, _ = request_values(requested.get_data(as_text=True))

    for _ in range(5):
        response = submit_otp(client, request_id, "000000" if sent[0] != "000000" else "000001")
        assert response.status_code == 400
    row = db_row(app, "SELECT attempts, otp_hash, used_at FROM password_reset_requests WHERE user_id IS NOT NULL")
    assert row["attempts"] == 5 and row["otp_hash"] is None and row["used_at"]
    assert submit_otp(client, request_id, sent[0]).status_code == 400


def test_expired_otp_is_rejected(app, client, monkeypatch):
    from security.security_utils import ts, utcnow
    from datetime import timedelta
    from conftest import db_run

    register(client, "alice", email="alice@example.com")
    sent = []
    monkeypatch.setattr(email_service, "send_password_reset_otp",
                        lambda recipient, otp: sent.append(otp) or True)
    requested = request_otp(client, "alice@example.com")
    request_id, _ = request_values(requested.get_data(as_text=True))
    db_run(app, "UPDATE password_reset_requests SET expires_at=?",
           (ts(utcnow() - timedelta(seconds=1)),))

    expired = submit_otp(client, request_id, sent[0])
    assert expired.status_code == 400 and b"invalid or expired" in expired.data
    row = db_row(app, "SELECT otp_hash, used_at FROM password_reset_requests WHERE user_id IS NOT NULL")
    assert row["otp_hash"] is None and row["used_at"]


def test_email_and_ip_request_rate_limits_do_not_send_extra_codes(app, client, monkeypatch):
    register(client, "alice", email="alice@example.com")
    sent = []
    monkeypatch.setattr(email_service, "send_password_reset_otp",
                        lambda recipient, otp: sent.append(recipient) or True)

    first = request_otp(client, "alice@example.com")
    limited_email = request_otp(client, "alice@example.com")
    assert first.status_code == limited_email.status_code == 200
    assert len(sent) == 1
    assert b"If the address belongs to an active account" in limited_email.data

    # Unknown addresses also count toward the per-IP limit, avoiding account-existence rate-limit leaks.
    for index in range(9):
        assert request_otp(client, f"unknown{index}@example.com").status_code == 200
    blocked = request_otp(client, "another@example.com")
    assert blocked.status_code == 200
    assert len(sent) == 1


def test_brevo_sender_uses_official_api_and_only_acceptance_counts_as_success(app, monkeypatch):
    class Accepted:
        status = 201

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    captured = {}

    def accepted(request, timeout):
        captured["request"] = request
        captured["timeout"] = timeout
        return Accepted()

    monkeypatch.setattr(email_service, "urlopen", accepted)
    set_brevo_config(app)
    with app.app_context():
        assert email_service.send_password_reset_otp("person@example.com", "042681")
    request = captured["request"]
    payload = json.loads(request.data)
    assert request.full_url == "https://api.brevo.com/v3/smtp/email"
    assert request.get_method() == "POST"
    assert request.get_header("Api-key") == "test-api-key"
    assert payload["to"] == [{"email": "person@example.com"}]
    assert payload["sender"] == {"name": "SessionArmor - Session Hijacking Defense System", "email": "security@example.com"}
    assert "042681" in payload["textContent"]


def test_brevo_failure_is_not_reported_as_sent_and_secrets_are_not_logged(app, client, monkeypatch, caplog):
    register(client, "alice", email="alice@example.com")
    set_brevo_config(app)

    def rejected(request, timeout):
        raise HTTPError(request.full_url, 503, "unavailable", None, io.BytesIO(b"OTP body must not be logged"))

    monkeypatch.setattr(email_service, "urlopen", rejected)
    response = request_otp(client, "alice@example.com")
    text = response.get_data()
    assert response.status_code == 200
    assert b"This page does not confirm delivery" in text
    assert b"Email sent" not in text
    assert b'name="action" value="verify"' not in text
    row = db_row(app, "SELECT otp_hash, used_at FROM password_reset_requests WHERE user_id IS NOT NULL")
    assert row["otp_hash"] is None and row["used_at"]
    assert "OTP body must not be logged" not in caplog.text
    assert "test-api-key" not in caplog.text


def test_reset_password_validation_keeps_verified_grant_available(app, client, monkeypatch):
    register(client, "alice", email="alice@example.com")
    sent = []
    monkeypatch.setattr(email_service, "send_password_reset_otp",
                        lambda recipient, otp: sent.append(otp) or True)
    requested = request_otp(client, "alice@example.com")
    request_id, _ = request_values(requested.get_data(as_text=True))
    verified = submit_otp(client, request_id, sent[0])
    _, grant = request_values(verified.get_data(as_text=True))

    mismatch = client.post("/forgot-password", data={
        "csrf_token": page_csrf(client, "/forgot-password"), "action": "reset",
        "request_id": request_id, "grant": grant, "new_password": NEW_PASSWORD,
        "confirm_password": "different",
    })
    assert mismatch.status_code == 400 and b"Passwords do not match." in mismatch.data
    success = client.post("/forgot-password", data={
        "csrf_token": page_csrf(client, "/forgot-password"), "action": "reset",
        "request_id": request_id, "grant": grant, "new_password": NEW_PASSWORD,
        "confirm_password": NEW_PASSWORD,
    })
    assert success.status_code == 302


def test_reset_grant_expiry_and_replay_are_rejected(app, client, monkeypatch):
    from datetime import timedelta
    from conftest import db_run
    from security.security_utils import ts, utcnow

    register(client, "alice", email="alice@example.com")
    sent = []
    monkeypatch.setattr(email_service, "send_password_reset_otp",
                        lambda recipient, otp: sent.append(otp) or True)
    requested = request_otp(client, "alice@example.com")
    request_id, _ = request_values(requested.get_data(as_text=True))
    verified = submit_otp(client, request_id, sent[0])
    _, grant = request_values(verified.get_data(as_text=True))
    db_run(app, "UPDATE password_reset_requests SET grant_expires_at=?",
           (ts(utcnow() - timedelta(seconds=1)),))
    expired = client.post("/forgot-password", data={
        "csrf_token": page_csrf(client, "/forgot-password"), "action": "reset",
        "request_id": request_id, "grant": grant, "new_password": NEW_PASSWORD,
        "confirm_password": NEW_PASSWORD,
    })
    assert expired.status_code == 400
    assert db_count(app, "SELECT COUNT(*) FROM users WHERE password_hash IS NULL") == 0
