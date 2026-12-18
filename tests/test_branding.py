import json
from pathlib import Path


OFFICIAL_NAME = "SessionArmor - Session Hijacking Defense System"
SHORT_NAME = "SessionArmor"


def test_public_page_titles_use_official_name(app, client):
    response = client.get("/login")
    assert response.status_code == 200
    assert f"<title>{OFFICIAL_NAME}</title>" in response.get_data(as_text=True)


def test_pwa_manifest_names(app, client):
    response = client.get("/static/manifest.webmanifest")
    assert response.status_code == 200
    manifest = json.loads(response.get_data(as_text=True))
    assert manifest["name"] == OFFICIAL_NAME
    assert manifest["short_name"] == SHORT_NAME


def test_extension_manifest_names(app):
    manifest_path = Path(app.root_path) / "extension" / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["name"] == OFFICIAL_NAME
    assert manifest["short_name"] == SHORT_NAME
