from types import SimpleNamespace

from conftest import PASSWORD, api, db_count, db_row, login, make_user, page_csrf, register
from security import notifications


_WEB_CONFIG = {
    "apiKey": "public-api-key",
    "authDomain": "session-armor-test.firebaseapp.com",
    "projectId": "session-armor-test",
    "messagingSenderId": "123456789",
    "appId": "1:123456789:web:abcdef",
}
_FID = "abcdefghijklmnopqrstuv"
_FID_2 = "zyxwvutsrqponmlkjihgfe"


def _enable_firebase_config(app, tmp_path):
    credentials = tmp_path / "firebase-admin.json"
    credentials.write_text("test-only placeholder", encoding="utf-8")
    app.config.update(
        FIREBASE_WEB_CONFIG=dict(_WEB_CONFIG),
        FIREBASE_VAPID_KEY="public-vapid-key",
        FIREBASE_CREDENTIALS=str(credentials),
    )


def test_notification_config_exposes_only_web_settings(app, tmp_path, client):
    _enable_firebase_config(app, tmp_path)
    app.config["FIREBASE_WEB_CONFIG"]["private_key"] = "must-not-be-exposed"
    response = client.get("/api/notifications/config")
    assert response.status_code == 200
    data = response.get_json()
    assert data == {"enabled": True, "firebase": _WEB_CONFIG, "vapid_key": "public-vapid-key"}
    assert "private_key" not in response.get_data(as_text=True)
    worker = client.get("/firebase-messaging-sw.js")
    assert worker.status_code == 200
    assert worker.headers["Service-Worker-Allowed"] == "/"
    worker_body = worker.get_data(as_text=True)
    assert "firebase.initializeApp" in worker_body
    assert "must-not-be-exposed" not in worker_body

    authenticated = make_user(app, "pushuser")
    page = authenticated.get("/").get_data(as_text=True)
    assert "sa-enable-notifications" in page
    assert "must-not-be-exposed" not in page


def test_installation_registration_is_authenticated_owner_scoped_and_removed_on_logout(app, admin, second_user):
    unauthenticated = app.test_client()
    csrf = page_csrf(unauthenticated)
    assert unauthenticated.post(
        "/api/notifications/installation", json={"fid": _FID},
        headers={"X-CSRF-Token": csrf},
    ).status_code == 401

    response = api(admin, "post", "/api/notifications/installation", {"fid": _FID, "user_id": 2})
    assert response.status_code == 200
    assert db_row(app, "SELECT user_id FROM fcm_installations WHERE fid = ?", (_FID,))["user_id"] == 1
    assert api(admin, "post", "/api/notifications/installation", {"fid": _FID_2}).status_code == 200
    assert db_count(app, "SELECT COUNT(*) FROM fcm_installations WHERE user_id = 1") == 2

    conflict = api(second_user, "post", "/api/notifications/installation", {"fid": _FID})
    assert conflict.status_code == 409 and conflict.get_json()["code"] == "FID_OWNERSHIP"

    assert admin.post("/logout", data={"csrf_token": page_csrf(admin, "/profile")}).status_code == 302
    assert db_count(app, "SELECT COUNT(*) FROM fcm_installations WHERE user_id = 1") == 0


def test_dispatch_sends_generic_event_and_cleans_unregistered_fid(app, admin, tmp_path, monkeypatch):
    _enable_firebase_config(app, tmp_path)
    assert api(admin, "post", "/api/notifications/installation", {"fid": _FID}).status_code == 200
    assert api(admin, "post", "/api/notifications/installation", {"fid": _FID_2}).status_code == 200

    from firebase_admin import messaging

    monkeypatch.setattr(notifications, "is_configured", lambda: True)
    monkeypatch.setattr(notifications, "_admin_app", lambda: object())
    sent = []

    def send(message, app=None):
        sent.append(message)
        return SimpleNamespace(responses=[
            SimpleNamespace(success=True, exception=None) for _ in message.fids
        ])

    monkeypatch.setattr(messaging, "send_each_for_multicast", send)
    with app.app_context():
        notifications.dispatch_event(10, "REPLAY_DETECTED", "blocked", 1, False)
        notifications.dispatch_event(11, "REPLAY_DETECTED", "blocked", 1, True)
    assert len(sent) == 1
    assert set(sent[0].fids) == {_FID, _FID_2}
    assert sent[0].data["title"] == "Session Armor – Security Alert"
    assert sent[0].data["body"] == (
        "Possible Session Hijacking Attempt Detected! Suspicious session activity was detected on another browser."
    )
    assert "password" not in " ".join(sent[0].data.values()).lower()

    with app.app_context():
        notifications.dispatch_event(12, "SESSION_CONTEXT_MISMATCH", "info", 1, False)
        notifications.dispatch_event(13, "LOGIN_SUCCESS", "allowed", 1, False)
    assert sent[1].data["title"] == "Session Armor – Security Alert"
    assert sent[2].data["title"] == "Login Successful"

    def send_unregistered(message, app=None):
        return SimpleNamespace(responses=[
            SimpleNamespace(success=False, exception=messaging.UnregisteredError("expired"))
            for _ in message.fids
        ])

    monkeypatch.setattr(messaging, "send_each_for_multicast", send_unregistered)
    with app.app_context():
        notifications.dispatch_event(14, "LOGIN_SUCCESS", "allowed", 1, False)
    assert db_count(app, "SELECT COUNT(*) FROM fcm_installations WHERE user_id = 1") == 0


def test_browser_context_change_is_recorded_and_shown_in_dashboard(app, admin, monkeypatch):
    sent = []
    monkeypatch.setattr(notifications, "dispatch_event", lambda *args: sent.append(args))
    second_browser = app.test_client()
    second_browser.set_cookie("sa_session", admin.get_cookie("sa_session").value)
    user_agent = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "Chrome/123.0.0.0 Safari/537.36"
    )
    response = second_browser.get("/api/devices", headers={"User-Agent": user_agent})
    assert response.status_code == 200
    event = db_row(app, "SELECT * FROM security_events WHERE event_type='SESSION_CONTEXT_MISMATCH'")
    assert event and event["severity"] == "medium" and event["outcome"] == "info"
    assert "not proof of hijacking" in event["detail"]
    assert db_row(app, "SELECT * FROM incidents WHERE incident_type='Possible session reuse (browser context changed)'")
    assert sent and sent[-1][1] == "SESSION_CONTEXT_MISMATCH"

    dashboard = second_browser.get("/api/dashboard/stats", headers={"User-Agent": user_agent}).get_json()["data"]
    activity = next(row for row in dashboard["recent_events"] if row["id"] == event["id"])
    assert activity["browser"] == "Chrome"
    assert activity["device"] == "Unbound browser"
    assert activity["status"] == "under_investigation"
    assert activity["status_label"] == "Under investigation"
    assert "user_agent" not in activity


def test_ip_only_session_change_remains_advisory_without_push(app, admin):
    from security.notifications import _notification

    response = admin.get("/api/devices", environ_overrides={"REMOTE_ADDR": "192.0.2.10"})
    assert response.status_code == 200
    event = db_row(app, "SELECT * FROM security_events WHERE event_type='CONTEXT_CHANGE'")
    assert event and event["severity"] == "low"
    assert _notification("CONTEXT_CHANGE", "allowed") is None


def test_new_browser_context_event_is_only_recorded_once_for_same_user_agent(app, client):
    assert register(client, "alice", password=PASSWORD).status_code == 302
    assert db_count(app, "SELECT COUNT(*) FROM security_events WHERE event_type='USER_REGISTERED'") == 1
    assert login(client).status_code == 302
    assert db_count(app, "SELECT COUNT(*) FROM security_events WHERE event_type='NEW_DEVICE_LOGIN'") == 1
    assert db_count(app, "SELECT COUNT(*) FROM security_events WHERE event_type='SESSION_CONTEXT_MISMATCH'") == 0
    assert client.post("/logout", data={"csrf_token": page_csrf(client, "/profile")}).status_code == 302
    assert login(client).status_code == 302
    assert db_count(app, "SELECT COUNT(*) FROM security_events WHERE event_type='NEW_DEVICE_LOGIN'") == 1
