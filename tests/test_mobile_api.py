from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
import base64

PASSWORD = "Str0ng!Passw0rd"


def ecdsa_public_key_b64():
    private = ec.generate_private_key(ec.SECP256R1())
    der = private.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(der).decode("ascii")


def test_mobile_registration_login_and_pairing(app, client):
    response = client.post("/api/mobile/auth/register", json={
        "email": "mobile@example.com", "display_name": "Mobile User", "password": PASSWORD,
    })
    assert response.status_code == 201

    login = client.post("/api/mobile/auth/login", json={
        "identifier": "mobile@example.com", "password": PASSWORD,
    })
    assert login.status_code == 200
    data = login.get_json()
    assert data["ok"] and data["access_token"].startswith("sam_")

    headers = {"Authorization": "Bearer " + data["access_token"]}
    start = client.post("/api/mobile/pair/start", headers=headers)
    assert start.status_code == 200
    code = start.get_json()["code"]

    complete = client.post("/api/mobile/pair/complete",
                           headers=headers,
                           json={"code": code, "public_key": ecdsa_public_key_b64(),
                                 "name": "Test Android"})
    assert complete.status_code == 200
    assert complete.get_json()["ok"]

    status = client.post("/api/mobile/devices/status", headers=headers)
    assert status.status_code == 200
    assert status.get_json()["paired"] is True


def test_mobile_pairing_rejects_invalid_key(app, client):
    client.post("/api/mobile/auth/register", json={
        "email": "mobile2@example.com", "display_name": "Mobile User", "password": PASSWORD,
    })
    login = client.post("/api/mobile/auth/login", json={
        "identifier": "mobile2@example.com", "password": PASSWORD,
    }).get_json()
    headers = {"Authorization": "Bearer " + login["access_token"]}
    start = client.post("/api/mobile/pair/start", headers=headers).get_json()
    response = client.post("/api/mobile/pair/complete", headers=headers,
                           json={"code": start["code"], "public_key": "not-a-key", "name": "Android"})
    assert response.status_code == 400
    assert response.get_json()["code"] == "DEVICE_KEY_INVALID"


def test_mobile_incident_is_recorded(app, client):
    client.post("/api/mobile/auth/register", json={
        "email": "mobile3@example.com", "display_name": "Mobile User", "password": PASSWORD,
    })
    login = client.post("/api/mobile/auth/login", json={
        "identifier": "mobile3@example.com", "password": PASSWORD,
    }).get_json()
    headers = {"Authorization": "Bearer " + login["access_token"]}
    response = client.post("/api/mobile/incidents", headers=headers, json={
        "incident_type": "malicious_domain",
        "severity": "high",
        "destination_host": "example.invalid",
        "detail": "Test incident",
    })
    assert response.status_code == 200
    assert response.get_json()["ok"]
