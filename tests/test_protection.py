"""Device Protection Connect: connect/disconnect truthfulness, heartbeat expiry, extension pairing and reports."""
import json
from datetime import timedelta
from pathlib import Path

import pytest

from conftest import PASSWORD, api, bound_device, db_count, db_row, db_run, make_user, signed_headers
from security.device_verification import fingerprint
from security import web_risk
from security.security_utils import challenge_message, ts, utcnow

VECTORS = json.loads((Path(__file__).parent / "vectors" / "web_risk_vectors.json").read_text())


def test_static_javascript_files_use_javascript_mime_type(app):
    client = app.test_client()
    static_js = Path(__file__).parent.parent / "static" / "js"
    for path in sorted(static_js.glob("*.js")):
        response = client.get("/static/js/" + path.name)
        assert response.status_code == 200
        assert response.mimetype == "application/javascript"
        assert response.data


def test_extension_requests_server_access_only_when_pairing():
    manifest = json.loads((Path(__file__).parent.parent / "extension" / "manifest.json").read_text())
    assert manifest["optional_host_permissions"] == ["http://*/*", "https://*/*"]
    assert manifest["host_permissions"] == ["https://session-armor.onrender.com/*"]
    assert manifest["externally_connectable"]["matches"] == ["https://session-armor.onrender.com/*"]


def test_extension_external_pairing_is_origin_constrained():
    background = (Path(__file__).parent.parent / "extension" / "background.js").read_text()
    content = (Path(__file__).parent.parent / "extension" / "content.js").read_text(encoding="utf-8")
    assert 'chrome.runtime.onMessageExternal.addListener' in background
    assert 'sender.origin !== PRODUCTION_ORIGIN' in background
    assert 'new URL(sender.tab.url).origin !== PRODUCTION_ORIGIN' in background
    assert 'validProductionPairRequest' in background
    assert 'session-armor-connect' in content


def test_extension_pairing_insert_does_not_use_returning():
    protection_source = (Path(__file__).parent.parent / "security" / "protection.py").read_text(encoding="utf-8")
    pairing_insert = protection_source[
        protection_source.index("INSERT INTO devices"):
        protection_source.index("registered_at, is_test) VALUES", protection_source.index("INSERT INTO devices")) + 120
    ]
    assert "RETURNING" not in pairing_insert.upper()
    assert "device_cursor.lastrowid" in protection_source


def test_protection_page_exposes_separate_optional_store_configuration(admin):
    response = admin.get("/protection")
    html = response.get_data(as_text=True)
    assert "Protect Your Chrome Browser" in html
    assert "Connect Browser" in html
    assert "Chrome Web Store listing not configured" in html


# ------------------------------------------------------------------ risk engine
@pytest.mark.parametrize("v", VECTORS, ids=lambda v: f"{v['host']}-{v['scheme']}-{len(v['signals'])}")
def test_analyzer_vectors(v):
    r = web_risk.analyze(v["host"], v["scheme"], v["signals"])
    assert r["level"] == v["level"], r
    assert all(code in r["reasons"] for code in v["must_include"]), r
    assert r["score"] == v["score"] and r["reasons"] == v["reasons"]


# --------------------------------------------------------------- connect/disconnect
def test_status_unavailable_without_verified_device(admin):
    st = admin.get("/api/protection/status").get_json()
    assert st["state"] == "unavailable" and st["reason"] == "no_device"
    assert st["services"][-1]["key"] == "vpn" and st["services"][-1]["state"] == "unavailable"


def test_connect_requires_device_proof(app, admin):
    bound_device(app, admin)
    # Valid cookie + CSRF-less call with NO signature must be refused (this is the "stolen cookie" case).
    res = admin.post("/api/secure/protection/connect", json={})
    assert res.status_code in (401, 403) and res.get_json()["code"] == "DEVICE_PROOF_MISSING"
    assert db_count(app, "SELECT COUNT(*) FROM protection_sessions") == 0
    assert admin.get("/api/protection/status").get_json()["state"] == "disconnected"


def test_connect_unbound_session_refused(app, admin):
    res = admin.post("/api/secure/protection/connect", json={})
    assert res.status_code == 403 and res.get_json()["code"] == "DEVICE_NOT_BOUND"


def test_full_connect_disconnect_cycle(app, admin):
    key, uid = bound_device(app, admin)
    res = admin.post("/api/secure/protection/connect", data="{}", content_type="application/json",
                     headers=signed_headers(key, uid, path="/api/secure/protection/connect", body=b"{}"))
    assert res.status_code == 200, res.get_json()
    data = res.get_json()
    assert data["state"] == "connected" and data["device"]["name"] == "Test PC"
    assert data["connected_at"] and data["heartbeats"] == 1
    assert db_count(app, "SELECT COUNT(*) FROM security_events WHERE event_type='PROTECTION_CONNECTED'") == 1
    assert admin.get("/api/protection/status").get_json()["state"] == "connected"

    off = api(admin, "post", "/api/protection/disconnect").get_json()
    assert off["ok"] and off["state"] == "disconnected"
    row = db_row(app, "SELECT * FROM protection_sessions ORDER BY id DESC")
    assert row["status"] == "disconnected" and row["disconnect_reason"] == "user_request"
    assert db_count(app, "SELECT COUNT(*) FROM security_events WHERE event_type='PROTECTION_DISCONNECTED'") == 1
    # last connected time survives the disconnect
    assert admin.get("/api/protection/status").get_json()["last_connected_at"] == row["connected_at"]


def test_connect_replay_is_rejected(app, admin):
    key, uid = bound_device(app, admin)
    h = signed_headers(key, uid, path="/api/secure/protection/connect", body=b"{}")
    first = admin.post("/api/secure/protection/connect", data="{}", content_type="application/json", headers=h)
    second = admin.post("/api/secure/protection/connect", data="{}", content_type="application/json", headers=h)
    assert first.status_code == 200 and second.status_code == 409
    assert second.get_json()["code"] == "REPLAY_DETECTED"


def test_connection_expires_without_heartbeat(app, admin):
    key, uid = bound_device(app, admin)
    admin.post("/api/secure/protection/connect", data="{}", content_type="application/json",
               headers=signed_headers(key, uid, path="/api/secure/protection/connect", body=b"{}"))
    old = ts(utcnow() - timedelta(seconds=120))
    db_run(app, "UPDATE protection_sessions SET last_heartbeat_at = ?", (old,))
    st = admin.get("/api/protection/status").get_json()
    assert st["state"] == "disconnected"      # never keeps claiming CONNECTED without a heartbeat
    assert db_row(app, "SELECT disconnect_reason r FROM protection_sessions")["r"] == "heartbeat_lost"
    assert db_count(app, "SELECT COUNT(*) FROM security_events WHERE event_type='PROTECTION_LOST'") == 1


def test_heartbeat_keeps_connection_alive(app, admin):
    key, uid = bound_device(app, admin)
    admin.post("/api/secure/protection/connect", data="{}", content_type="application/json",
               headers=signed_headers(key, uid, path="/api/secure/protection/connect", body=b"{}"))
    db_run(app, "UPDATE protection_sessions SET last_heartbeat_at = ?", (ts(utcnow() - timedelta(seconds=30)),))
    hb = admin.post("/api/secure/protection/heartbeat", data="{}", content_type="application/json",
                    headers=signed_headers(key, uid, path="/api/secure/protection/heartbeat", body=b"{}"))
    assert hb.status_code == 200 and hb.get_json()["connected"] is True
    st = admin.get("/api/protection/status").get_json()
    assert st["state"] == "connected" and st["last_heartbeat_age"] <= 3 and st["heartbeats"] == 2


def test_revoked_device_cannot_connect(app, admin):
    key, uid = bound_device(app, admin)
    api(admin, "post", f"/api/devices/{uid}/revoke")
    res = admin.post("/api/secure/protection/connect", data="{}", content_type="application/json",
                     headers=signed_headers(key, uid, path="/api/secure/protection/connect", body=b"{}"))
    assert res.status_code == 403 and res.get_json()["code"] == "DEVICE_REVOKED"


def test_users_cannot_see_each_others_protection(app, admin):
    key, uid = bound_device(app, admin)
    admin.post("/api/secure/protection/connect", data="{}", content_type="application/json",
               headers=signed_headers(key, uid, path="/api/secure/protection/connect", body=b"{}"))
    bob = make_user(app, "bob")
    assert bob.get("/api/protection/status").get_json()["state"] == "unavailable"
    assert api(bob, "post", "/api/protection/disconnect").get_json()["changed"] is False
    assert admin.get("/api/protection/status").get_json()["state"] == "connected"


# ----------------------------------------------------------- extension pairing + API
def pair(app, client, name="Test Chrome", key=None):
    from security.simulations import Lab
    key = key or Lab.keypair()
    code = api(client, "post", "/api/protection/pairing-code", {"password": PASSWORD}).get_json()["code"]
    anon = app.test_client()
    res = anon.post("/api/ext/pair", json={"code": code, "name": name, "browser": "Chrome 130", "version": "1.0.0",
                                           "public_key": Lab.public_b64(key)})
    return code, res, key


def connect_protection(app, client):
    key, uid = bound_device(app, client)
    client.post("/api/secure/protection/connect", data="{}", content_type="application/json",
                headers=signed_headers(key, uid, path="/api/secure/protection/connect", body=b"{}"))
    return key, uid


def connect_paired_extension(client, paired, key):
    from security.simulations import Lab

    uid = paired["device_uid"]
    challenge = api(client, "post", f"/api/devices/{uid}/challenge").get_json()
    signature = Lab.sign(key, challenge_message(challenge["challenge_id"], challenge["challenge"]))
    verified = api(client, "post", f"/api/devices/{uid}/verify",
                   {"challenge_id": challenge["challenge_id"], "signature": signature})
    assert verified.status_code == 200, verified.get_json()
    connected = client.post("/api/secure/protection/connect", data="{}", content_type="application/json",
                            headers=signed_headers(key, uid, path="/api/secure/protection/connect", body=b"{}"))
    assert connected.status_code == 200, connected.get_json()


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def test_pairing_requires_password(app, admin):
    res = api(admin, "post", "/api/protection/pairing-code", {"password": "wrong-password"})
    assert res.status_code == 403 and res.get_json()["code"] == "REAUTH_FAILED"


def test_pairing_code_api_requires_csrf_and_returns_a_real_code(admin):
    missing_csrf = admin.post("/api/protection/pairing-code", json={"password": PASSWORD})
    assert missing_csrf.status_code == 400
    assert missing_csrf.get_json()["code"] == "CSRF_FAILED"

    response = api(admin, "post", "/api/protection/pairing-code", {"password": PASSWORD})
    body = response.get_json()
    assert response.status_code == 200 and body["ok"]
    assert len(body["code"].replace("-", "")) == 8
    assert body["expires_in"] == 600


def test_pairing_code_is_single_use_and_stored_hashed(app, admin):
    code, res, _key = pair(app, admin)
    assert res.status_code == 200
    body = res.get_json()
    assert body["token"].startswith("sat_") and body["client_uid"].startswith("ext_")
    raw = code.replace("-", "")
    stored = db_row(app, "SELECT * FROM extension_clients")
    assert body["token"] not in stored["token_hash"] and stored["token_hash"] != body["token"]
    assert raw not in db_row(app, "SELECT code_hash h FROM extension_pairings")["h"]
    device = db_row(app, "SELECT * FROM devices WHERE device_uid = ?", (body["device_uid"],))
    assert device["user_id"] == stored["user_id"]
    assert device["verification_status"] == "unverified" and device["trust_status"] == "untrusted"
    again = app.test_client().post("/api/ext/pair", json={"code": code, "name": "x"})
    assert again.status_code == 403 and again.get_json()["code"] == "PAIR_INVALID"


def test_repairing_same_device_rotates_extension_token_without_duplicate_records(app, admin):
    from security.simulations import Lab
    key = Lab.keypair()
    _code, first, _key = pair(app, admin, key=key)
    _code, second, _key = pair(app, admin, key=key)
    first_body, second_body = first.get_json(), second.get_json()

    assert first_body["device_uid"] == second_body["device_uid"]
    assert first_body["client_uid"] == second_body["client_uid"]
    assert first_body["token"] != second_body["token"]
    assert db_count(app, "SELECT COUNT(*) FROM devices") == 1
    assert db_count(app, "SELECT COUNT(*) FROM extension_clients") == 1
    ext = app.test_client()
    assert ext.post("/api/ext/heartbeat", json={}, headers=auth(first_body["token"])).status_code == 401
    assert ext.post("/api/ext/heartbeat", json={}, headers=auth(second_body["token"])).status_code == 200


def test_paired_extension_device_requires_genuine_verification_before_protection(app, admin):
    from security.simulations import Lab

    _code, paired, key = pair(app, admin)
    assert paired.status_code == 200, paired.get_json()
    body = paired.get_json()
    uid = body["device_uid"]
    device = db_row(app, "SELECT * FROM devices WHERE device_uid = ?", (uid,))
    client = db_row(app, "SELECT * FROM extension_clients WHERE client_uid = ?", (body["client_uid"],))
    assert device["user_id"] == client["user_id"]
    assert device["id"] == client["device_id"]
    assert device["key_fingerprint"] == fingerprint(Lab.public_b64(key))
    assert device["verification_status"] == "unverified"
    assert db_row(app, "SELECT device_id FROM sessions")["device_id"] is None

    not_bound = admin.post("/api/secure/protection/connect", json={})
    assert not_bound.status_code == 403 and not_bound.get_json()["code"] == "DEVICE_NOT_BOUND"
    assert db_count(app, "SELECT COUNT(*) FROM protection_sessions") == 0

    challenge = api(admin, "post", f"/api/devices/{uid}/challenge").get_json()
    signature = Lab.sign(key, challenge_message(challenge["challenge_id"], challenge["challenge"]))
    verified = api(admin, "post", f"/api/devices/{uid}/verify",
                   {"challenge_id": challenge["challenge_id"], "signature": signature})
    assert verified.status_code == 200, verified.get_json()
    assert verified.get_json()["device"]["verification_status"] == "verified"
    assert db_row(app, "SELECT verification_status, trust_status FROM devices WHERE device_uid = ?", (uid,))[
        "verification_status"] == "verified"
    assert db_row(app, "SELECT device_id FROM sessions")["device_id"] == device["id"]
    assert admin.get("/api/devices").get_json()["session_device"] == uid
    assert admin.get("/api/protection/status").get_json()["device"]["uid"] == uid

    connected = admin.post("/api/secure/protection/connect", data="{}", content_type="application/json",
                           headers=signed_headers(key, uid, path="/api/secure/protection/connect", body=b"{}"))
    assert connected.status_code == 200, connected.get_json()
    assert connected.get_json()["state"] == "connected"
    assert db_count(app, "SELECT COUNT(*) FROM protection_sessions WHERE status='connected'") == 1


def test_unverified_extension_cannot_borrow_another_devices_protection(app, admin):
    connect_protection(app, admin)
    _code, paired, _key = pair(app, admin)
    token = paired.get_json()["token"]
    ext = app.test_client()

    heartbeat = ext.post("/api/ext/heartbeat", json={"enabled": True}, headers=auth(token)).get_json()
    assert heartbeat["ok"] and heartbeat["protection_connected"] is False
    report = ext.post("/api/ext/report", json={"host": "paypa1.com", "scheme": "https"},
                      headers=auth(token))
    assert report.status_code == 409 and report.get_json()["code"] == "PROTECTION_DISCONNECTED"
    assert db_count(app, "SELECT COUNT(*) FROM web_threat_reports") == 0


def test_pairing_rejects_missing_or_invalid_key_without_consuming_code(app, admin):
    code = api(admin, "post", "/api/protection/pairing-code", {"password": PASSWORD}).get_json()["code"]
    anon = app.test_client()
    missing = anon.post("/api/ext/pair", json={"code": code})
    invalid = anon.post("/api/ext/pair", json={"code": code, "public_key": "not-a-key"})
    assert missing.status_code == invalid.status_code == 400
    assert db_count(app, "SELECT COUNT(*) FROM devices") == 0

    from security.simulations import Lab
    key = Lab.keypair()
    valid = anon.post("/api/ext/pair", json={"code": code, "public_key": Lab.public_b64(key)})
    assert valid.status_code == 200, valid.get_json()
    assert db_count(app, "SELECT COUNT(*) FROM devices") == 1


def test_pairing_code_expires(app, admin):
    code = api(admin, "post", "/api/protection/pairing-code", {"password": PASSWORD}).get_json()["code"]
    db_run(app, "UPDATE extension_pairings SET expires_at = ?", (ts(utcnow() - timedelta(seconds=1)),))
    res = app.test_client().post("/api/ext/pair", json={"code": code})
    assert res.status_code == 403


def test_pairing_is_rate_limited(app, admin):
    anon = app.test_client()
    codes = [anon.post("/api/ext/pair", json={"code": "AAAA-AAA" + str(i % 10)}).status_code for i in range(12)]
    assert codes[:8] == [403] * 8 and 429 in codes[8:]


def test_extension_endpoints_need_valid_token(app, admin):
    anon = app.test_client()
    assert anon.post("/api/ext/heartbeat", json={}).status_code == 401
    assert anon.post("/api/ext/heartbeat", json={}, headers=auth("sat_not-a-real-token")).status_code == 401
    assert anon.post("/api/ext/heartbeat", json={}, headers={"Authorization": "Basic abc"}).status_code == 401
    # a normal login cookie is NOT an extension credential
    assert admin.post("/api/ext/heartbeat", json={}).status_code == 401
    assert db_count(app, "SELECT COUNT(*) FROM security_events WHERE event_type='EXTENSION_AUTH_FAILED'") >= 3


def test_extension_heartbeat_syncs_protection_state(app, admin):
    _, res, key = pair(app, admin)
    token = res.get_json()["token"]
    ext = app.test_client()
    hb = ext.post("/api/ext/heartbeat", json={"enabled": True, "pages_checked_delta": 7, "version": "1.0.0"},
                  headers=auth(token)).get_json()
    assert hb["ok"] and hb["protection_connected"] is False
    connect_paired_extension(admin, res.get_json(), key)
    assert ext.post("/api/ext/heartbeat", json={"enabled": True}, headers=auth(token)).get_json()["protection_connected"]
    st = admin.get("/api/protection/status").get_json()
    ext_service = next(s for s in st["services"] if s["key"] == "extension")
    assert ext_service["state"] == "active" and st["extensions"][0]["pages_checked"] == 7
    api(admin, "post", "/api/protection/disconnect")
    assert ext.post("/api/ext/heartbeat", json={}, headers=auth(token)).get_json()["protection_connected"] is False


def test_extension_turned_off_is_reported_honestly(app, admin):
    _, res, key = pair(app, admin)
    token = res.get_json()["token"]
    connect_paired_extension(admin, res.get_json(), key)
    app.test_client().post("/api/ext/heartbeat", json={"enabled": False}, headers=auth(token))
    st = admin.get("/api/protection/status").get_json()
    assert next(s for s in st["services"] if s["key"] == "extension")["state"] == "paused"


def test_report_flow_server_rescores_and_dedupes(app, admin):
    _, res, key = pair(app, admin)
    token = res.get_json()["token"]
    ext = app.test_client()
    body = {"host": "paypa1.com", "scheme": "https", "level": "dangerous"}
    # Protection not connected -> reports are refused, not silently accepted.
    assert ext.post("/api/ext/report", json=body, headers=auth(token)).status_code == 409
    connect_paired_extension(admin, res.get_json(), key)
    first = ext.post("/api/ext/report", json=body, headers=auth(token)).get_json()
    assert first["level"] == "dangerous" and first["stored"] and not first["duplicate"]
    again = ext.post("/api/ext/report", json=body, headers=auth(token)).get_json()
    assert again["duplicate"] and db_count(app, "SELECT COUNT(*) FROM web_threat_reports") == 1
    assert db_row(app, "SELECT occurrences o FROM web_threat_reports")["o"] == 2
    assert db_count(app, "SELECT COUNT(*) FROM security_events WHERE event_type='WEB_THREAT_DANGEROUS'") == 1
    # Client lies about the verdict: server uses its own analysis.
    lie = ext.post("/api/ext/report", json={"host": "github.com", "scheme": "https", "level": "dangerous"},
                   headers=auth(token)).get_json()
    assert lie["level"] == "safe" and not lie["stored"]
    st = admin.get("/api/protection/status").get_json()
    assert st["threats_24h"]["dangerous"] == 2 and st["alerts"][0]["title"].endswith("paypa1.com")


@pytest.mark.parametrize("payload", [
    {"host": "evil.com/path?token=abc", "scheme": "https"},
    {"host": "a.com", "scheme": "javascript"},
    {"host": "", "scheme": "https"},
    {"host": "x" * 300, "scheme": "https"},
    {"scheme": "https"},
])
def test_report_validation_rejects_urls_and_junk(app, admin, payload):
    _, res, key = pair(app, admin)
    connect_paired_extension(admin, res.get_json(), key)
    r = app.test_client().post("/api/ext/report", json=payload, headers=auth(res.get_json()["token"]))
    assert r.status_code == 400 and r.get_json()["code"] == "VALIDATION"
    assert db_count(app, "SELECT COUNT(*) FROM web_threat_reports") == 0


def test_revoked_extension_is_locked_out(app, admin):
    _, res, _key = pair(app, admin)
    token, uid = res.get_json()["token"], res.get_json()["client_uid"]
    assert api(admin, "post", f"/api/protection/extensions/{uid}/revoke").get_json()["ok"]
    r = app.test_client().post("/api/ext/heartbeat", json={}, headers=auth(token))
    assert r.status_code == 401 and r.get_json()["code"] == "EXT_REVOKED"


def test_other_user_cannot_revoke_my_extension(app, admin):
    _, res, _key = pair(app, admin)
    bob = make_user(app, "bob")
    assert api(bob, "post", f"/api/protection/extensions/{res.get_json()['client_uid']}/revoke").status_code == 404


def test_extension_cors_only_for_extension_origins(app, admin):
    c = app.test_client()
    ok = c.options("/api/ext/heartbeat", headers={"Origin": "chrome-extension://abcdefghijklmnop",
                                                  "Access-Control-Request-Method": "POST"})
    assert ok.headers["Access-Control-Allow-Origin"] == "chrome-extension://abcdefghijklmnop"
    web = c.options("/api/ext/heartbeat", headers={"Origin": "https://evil.example"})
    assert "Access-Control-Allow-Origin" not in web.headers
    other = c.get("/api/protection/status", headers={"Origin": "chrome-extension://abcdefghijklmnop"})
    assert "Access-Control-Allow-Origin" not in other.headers   # cookie-authenticated API never gets CORS


def test_secrets_never_appear_in_status_or_pages(app, admin):
    _, res, _key = pair(app, admin)
    token = res.get_json()["token"]
    connect_protection(app, admin)
    assert token not in admin.get("/api/protection/status").get_data(as_text=True)
    assert token not in admin.get("/protection").get_data(as_text=True)
    assert token not in admin.get("/").get_data(as_text=True)
