"""Welcome email registration flow and Brevo payload behavior."""
import json
from pathlib import Path
from urllib.error import HTTPError

from flask import url_for

from conftest import PASSWORD, db_row, register
from security import email_service


def test_registration_sends_one_welcome_email_after_account_creation(app, client, monkeypatch):
    app.config["TESTING"] = False
    app.config["SA_PUBLIC_URL"] = "https://app.example.com"
    sent = []

    def fake_send(recipient, display_name, dashboard_url, logo_url):
        assert db_row(app, "SELECT id FROM users WHERE email = ?", (recipient,)) is not None
        sent.append((recipient, display_name, dashboard_url, logo_url))
        return True

    monkeypatch.setattr(email_service, "send_welcome_email", fake_send)

    response = register(client, "alice", email="alice@example.com")

    assert response.status_code == 302
    assert sent == [(
        "alice@example.com",
        "Alice",
        "https://app.example.com/",
        "https://app.example.com/static/images/logo.svg",
    )]


def test_duplicate_registration_does_not_send_another_welcome_email(app, client, monkeypatch):
    app.config["TESTING"] = False
    app.config["SA_PUBLIC_URL"] = "https://app.example.com"
    sent = []
    monkeypatch.setattr(email_service, "send_welcome_email",
                        lambda *args: sent.append(args) or True)

    assert register(client, "alice", email="alice@example.com").status_code == 302
    duplicate = register(client, "alice2", email="alice@example.com")

    assert duplicate.status_code == 400
    assert len(sent) == 1


def test_brevo_welcome_email_failure_does_not_fail_registration(app, client, monkeypatch, caplog):
    app.config.update(
        TESTING=False,
        BREVO_API_KEY="test-api-key",
        BREVO_SENDER_EMAIL="security@example.com",
        BREVO_SENDER_NAME="SessionArmor - Session Hijacking Defense System",
        SA_PUBLIC_URL="https://app.example.com",
    )

    def rejected(request, timeout):
        raise HTTPError(request.full_url, 503, "unavailable", None, None)

    monkeypatch.setattr(email_service, "urlopen", rejected)

    response = register(client, "alice", email="alice@example.com")

    assert response.status_code == 302
    assert db_row(app, "SELECT id FROM users WHERE email = ?", ("alice@example.com",)) is not None
    assert "Brevo did not accept welcome email (HTTP 503)" in caplog.text
    assert "test-api-key" not in caplog.text
    assert PASSWORD not in caplog.text


def test_welcome_email_missing_brevo_configuration_is_reported(app, caplog):
    app.config.update(BREVO_API_KEY="", BREVO_SENDER_EMAIL="", BREVO_SENDER_NAME="")
    with app.app_context():
        assert not email_service.send_welcome_email(
            "alice@example.com",
            "Alice",
            "https://app.example.com/",
            "https://app.example.com/static/images/logo.svg",
        )
    assert "Brevo sender configuration is incomplete" in caplog.text
    assert "test-api-key" not in caplog.text


def test_welcome_email_payload_has_inline_design_and_dashboard_url(app, monkeypatch):
    class Accepted:
        status = 201

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    captured = {}

    def accepted(request, timeout):
        captured["request"] = request
        return Accepted()

    monkeypatch.setattr(email_service, "urlopen", accepted)
    app.config.update(
        BREVO_API_KEY="test-api-key",
        BREVO_SENDER_EMAIL="security@example.com",
        BREVO_SENDER_NAME="SessionArmor - Session Hijacking Defense System",
        SA_PUBLIC_URL="https://session-armor.example.com",
    )

    with app.test_request_context("/"):
        dashboard_url = app.config["SA_PUBLIC_URL"] + url_for("dashboard.index")
        logo_url = app.config["SA_PUBLIC_URL"] + url_for("static", filename="images/logo.svg")
        assert email_service.send_welcome_email(
            "alice@example.com", "Avery & Co", dashboard_url, logo_url)

    payload = json.loads(captured["request"].data)
    assert payload["subject"] == "Welcome to SessionArmor - Session Hijacking Defense System!"
    assert payload["to"] == [{"email": "alice@example.com"}]
    assert 'href="https://session-armor.example.com/"' in payload["htmlContent"]
    assert 'src="https://session-armor.example.com/static/images/logo.svg"' in payload["htmlContent"]
    assert "Avery &amp; Co" in payload["htmlContent"]
    assert "Session Hijacking Defense System" in payload["htmlContent"]
    assert "Welcome to SessionArmor - Session Hijacking Defense System!" in payload["htmlContent"]
    assert "Your account has been successfully created. You are now part of our community for a safer and more secure online experience." in payload["htmlContent"]
    assert "Your account is active and ready to use." in payload["htmlContent"]
    assert "Go to Dashboard" in payload["htmlContent"]
    assert "style=" in payload["htmlContent"]
    assert 'width="52" height="52"' in payload["htmlContent"]
    logo_path = Path(app.static_folder, "images", "logo.svg")
    assert logo_path.is_file()
    response = app.test_client().get("/static/images/logo.svg")
    assert response.status_code == 200
    assert response.mimetype == "image/svg+xml"


def test_registration_requires_public_https_url_before_sending_logo_link(app, client, monkeypatch, caplog):
    app.config.update(TESTING=False, SA_PUBLIC_URL="http://localhost:5000")
    sent = []
    monkeypatch.setattr(email_service, "send_welcome_email", lambda *args: sent.append(args) or True)

    response = register(client, "alice", email="alice@example.com")

    assert response.status_code == 302
    assert sent == []
    assert "configure SA_PUBLIC_URL as the public HTTPS application URL" in caplog.text
