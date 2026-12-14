"""Device verification, invalid proofs, replay protection, stale requests."""
from conftest import PASSWORD, api, bound_device, db_count, db_row, db_run, signed_headers
from security.security_utils import challenge_message
from security.simulations import Lab

PING = "/api/secure/ping"


def ping(client, headers=None, body=b'{"lab":true}'):
    return client.post(PING, data=body, headers={"Content-Type": "application/json", **(headers or {})})


# ---------------------------------------------------------------- registration
def test_device_registration_requires_password_confirmation(app, admin):
    key = Lab.keypair()
    payload = {"name": "PC", "browser": "x", "public_key": Lab.public_b64(key)}
    assert api(admin, "post", "/api/devices/register", {**payload, "password": "wrong"}).status_code == 403
    assert db_count(app, "SELECT COUNT(*) FROM devices") == 0
    assert db_count(app, "SELECT COUNT(*) FROM security_events WHERE event_type='REAUTH_FAILED'") == 1
    assert api(admin, "post", "/api/devices/register", {**payload, "password": PASSWORD}).status_code == 201


def test_device_registration_rejects_invalid_keys(admin):
    for bad in ("", "not-base64!!", "QUJDRA=="):
        r = api(admin, "post", "/api/devices/register", {"name": "PC", "public_key": bad, "password": PASSWORD})
        assert r.status_code == 400, bad


def test_device_verification_happy_path(app, admin):
    key, uid = bound_device(app, admin)
    dev = db_row(app, "SELECT * FROM devices WHERE device_uid=?", (uid,))
    assert dev["verification_status"] == "verified" and dev["trust_status"] == "trusted"
    assert db_row(app, "SELECT device_id FROM sessions")["device_id"] == dev["id"]
    cols = [r[1] for r in __import__("sqlite3").connect(app.config["TEST_DATABASE"]).execute("PRAGMA table_info(devices)")]
    assert "private_key" not in cols  # the server schema has no place for a private key


def test_invalid_device_proof_is_rejected(app, admin):
    key = Lab.keypair()
    reg = api(admin, "post", "/api/devices/register",
              {"name": "PC", "browser": "x", "public_key": Lab.public_b64(key), "password": PASSWORD}).get_json()
    uid = reg["device"]["device_uid"]
    ch = api(admin, "post", f"/api/devices/{uid}/challenge").get_json()
    wrong_key = Lab.keypair()
    sig = Lab.sign(wrong_key, challenge_message(ch["challenge_id"], ch["challenge"]))
    r = api(admin, "post", f"/api/devices/{uid}/verify", {"challenge_id": ch["challenge_id"], "signature": sig})
    assert r.status_code == 403 and r.get_json()["code"] == "INVALID_DEVICE_PROOF"
    assert db_row(app, "SELECT device_id FROM sessions")["device_id"] is None        # session NOT bound
    assert db_row(app, "SELECT verification_status FROM devices")["verification_status"] == "unverified"
    assert db_row(app, "SELECT * FROM incidents WHERE incident_type='Invalid device proof'")


def test_challenge_cannot_be_reused_or_forged(app, admin):
    key = Lab.keypair()
    uid = api(admin, "post", "/api/devices/register", {"name": "PC", "browser": "x", "public_key": Lab.public_b64(key),
                                                       "password": PASSWORD}).get_json()["device"]["device_uid"]
    ch = api(admin, "post", f"/api/devices/{uid}/challenge").get_json()
    sig = Lab.sign(key, challenge_message(ch["challenge_id"], ch["challenge"]))
    body = {"challenge_id": ch["challenge_id"], "signature": sig}
    assert api(admin, "post", f"/api/devices/{uid}/verify", body).status_code == 200
    again = api(admin, "post", f"/api/devices/{uid}/verify", body)
    assert again.status_code == 409 and again.get_json()["code"] == "CHALLENGE_REUSED"
    bogus = api(admin, "post", f"/api/devices/{uid}/verify", {"challenge_id": "nope", "signature": sig})
    assert bogus.get_json()["code"] == "CHALLENGE_INVALID"


def test_expired_challenge_is_rejected(app, admin):
    key = Lab.keypair()
    uid = api(admin, "post", "/api/devices/register", {"name": "PC", "browser": "x", "public_key": Lab.public_b64(key),
                                                       "password": PASSWORD}).get_json()["device"]["device_uid"]
    ch = api(admin, "post", f"/api/devices/{uid}/challenge").get_json()
    db_run(app, "UPDATE verification_challenges SET expires_at='2000-01-01 00:00:00'")
    sig = Lab.sign(key, challenge_message(ch["challenge_id"], ch["challenge"]))
    r = api(admin, "post", f"/api/devices/{uid}/verify", {"challenge_id": ch["challenge_id"], "signature": sig})
    assert r.get_json()["code"] == "CHALLENGE_EXPIRED"


def test_user_cannot_verify_or_see_another_users_device(app, admin, second_user):
    key, uid = bound_device(app, admin)
    assert api(second_user, "post", f"/api/devices/{uid}/challenge").status_code == 404
    assert api(second_user, "delete", f"/api/devices/{uid}").status_code == 404


# ----------------------------------------------------------- signed requests
def test_valid_signed_request_is_accepted(app, admin):
    key, uid = bound_device(app, admin)
    r = ping(admin, signed_headers(key, uid))
    assert r.status_code == 200 and r.get_json()["ok"]


def test_cookie_without_device_proof_is_rejected(app, admin):
    bound_device(app, admin)
    r = ping(admin)
    assert r.status_code == 401 and r.get_json()["code"] == "DEVICE_PROOF_MISSING"
    assert db_row(app, "SELECT * FROM incidents WHERE incident_type LIKE 'Possible session replay%'")


def test_session_without_bound_device_is_refused(admin):
    assert ping(admin).get_json()["code"] == "DEVICE_NOT_BOUND"


def test_token_replay_is_detected(app, admin):
    key, uid = bound_device(app, admin)
    headers = signed_headers(key, uid)
    assert ping(admin, headers).status_code == 200
    r = ping(admin, headers)                                   # identical request, identical nonce
    assert r.status_code == 409 and r.get_json()["code"] == "REPLAY_DETECTED"
    assert db_count(app, "SELECT COUNT(*) FROM used_nonces") == 1
    assert db_row(app, "SELECT * FROM security_events WHERE event_type='REPLAY_DETECTED'")
    assert db_row(app, "SELECT * FROM incidents WHERE incident_type='Token replay detected'")


def test_expired_and_future_timestamps_are_rejected(app, admin):
    from security.security_utils import utcnow
    key, uid = bound_device(app, admin)
    now = int(utcnow().timestamp())
    for stamp in (now - 3600, now + 3600):
        r = ping(admin, signed_headers(key, uid, stamp=stamp))
        assert r.get_json()["code"] == "REQUEST_EXPIRED"
    assert db_count(app, "SELECT COUNT(*) FROM used_nonces") == 0     # stale requests never burn nonces


def test_signature_does_not_cover_a_different_body_or_path(app, admin):
    key, uid = bound_device(app, admin)
    headers = signed_headers(key, uid)
    tampered = ping(admin, headers, body=b'{"lab":false}')            # body changed after signing
    assert tampered.get_json()["code"] == "INVALID_DEVICE_PROOF"


def test_signature_from_another_key_is_rejected(app, admin):
    key, uid = bound_device(app, admin)
    r = ping(admin, signed_headers(Lab.keypair(), uid))
    assert r.get_json()["code"] == "INVALID_DEVICE_PROOF"


def test_unregistered_device_id_is_rejected(app, admin):
    key, _uid = bound_device(app, admin)
    assert ping(admin, signed_headers(key, "dev_doesnotexist")).get_json()["code"] == "DEVICE_UNREGISTERED"


def test_revoked_device_trust_blocks_protected_requests(app, admin):
    key, uid = bound_device(app, admin)
    assert api(admin, "post", f"/api/devices/{uid}/revoke").status_code == 200
    assert ping(admin, signed_headers(key, uid)).get_json()["code"] == "DEVICE_REVOKED"


def test_stolen_cookie_cannot_use_the_victims_device_id(app, admin):
    key, uid = bound_device(app, admin)
    thief = app.test_client()
    thief.set_cookie("sa_session", admin.get_cookie("sa_session").value)
    r = ping(thief, signed_headers(Lab.keypair(), uid))     # thief knows the cookie and device id, not the key
    assert r.get_json()["code"] == "INVALID_DEVICE_PROOF"


def test_burst_of_rejections_opens_pattern_incident(app, admin):
    bound_device(app, admin)
    for _ in range(6):
        ping(admin)
    assert db_row(app, "SELECT * FROM incidents WHERE incident_type='Suspicious request pattern'")
