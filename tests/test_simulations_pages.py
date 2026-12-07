"""Attack Simulation Lab endpoints, dashboard numbers, reports and a smoke test of every page."""
import json
import re

import pytest

from conftest import api, db_count, db_row
from security.simulations import SIMULATIONS

CORE = ["session_replay", "unauthorized_device", "token_replay", "expired_session", "revoked_session"]


@pytest.mark.parametrize("key", list(SIMULATIONS))
def test_each_simulation_runs_real_checks_and_passes(app, admin, key):
    r = api(admin, "post", f"/api/simulations/{key}")
    assert r.status_code == 200, r.get_data(as_text=True)
    res = r.get_json()["result"]
    assert res["test_passed"], json.dumps(res["steps"], indent=2)
    assert res["label"] in ("BLOCKED", "DETECTED", "REJECTED")
    assert res["detection_result"].startswith("Detected") and res["prevention_result"].startswith("Prevented")
    hostile = [s for s in res["steps"] if s["hostile"] and s["code"] != "CHECK"]
    assert hostile and not any(s["accepted"] for s in hostile)      # no hostile request was accepted
    stored = db_row(app, "SELECT * FROM simulation_results WHERE id=?", (res["id"],))
    assert stored and stored["test_passed"] == 1


def test_simulations_use_the_real_pipeline_and_leave_no_residue(app, admin):
    api(admin, "post", "/api/simulations/token_replay")
    assert db_count(app, "SELECT COUNT(*) FROM security_events WHERE event_type='REPLAY_DETECTED' AND is_simulated=1") >= 1
    assert db_count(app, "SELECT COUNT(*) FROM incidents WHERE is_simulated=1") >= 1
    assert db_count(app, "SELECT COUNT(*) FROM devices WHERE is_test=1") == 0                      # test devices deleted
    assert db_count(app, "SELECT COUNT(*) FROM sessions WHERE is_test=1 AND status='active'") == 0  # test sessions closed
    assert api(admin, "get", "/api/devices").status_code == 200                                    # real session untouched


def test_lab_covers_the_five_required_scenarios_and_run_all(app, admin):
    assert set(CORE) <= set(SIMULATIONS)
    r = api(admin, "post", "/api/simulations/run-all").get_json()
    assert r["ok"] and len(r["results"]) == len(SIMULATIONS) and all(x["test_passed"] for x in r["results"])
    assert api(admin, "post", "/api/simulations/nope").status_code == 404
    hist = api(admin, "get", "/api/simulations/history").get_json()["history"]
    assert len(hist) == len(SIMULATIONS)


def test_simulation_endpoints_need_login(client):
    assert client.post("/api/simulations/run-all", json={}, headers={"X-CSRF-Token": "x"}).status_code in (400, 401)


def test_dashboard_numbers_come_from_the_database(app, admin):
    empty = api(admin, "get", "/api/dashboard/stats?sim=0").get_json()["data"]["cards"]
    assert empty["blocked_attempts"] == 0 and empty["registered_devices"] == 0 and empty["active_sessions"] == 1
    api(admin, "post", "/api/simulations/run-all")
    with_sim = api(admin, "get", "/api/dashboard/stats?sim=1").get_json()["data"]
    real_only = api(admin, "get", "/api/dashboard/stats?sim=0").get_json()["data"]["cards"]
    assert with_sim["cards"]["blocked_attempts"] > 0 and real_only["blocked_attempts"] == 0
    assert with_sim["cards"]["open_incidents"] > 0 and with_sim["status"]["level"] == "at_risk"


def test_incident_actions_and_filters(app, admin):
    api(admin, "post", "/api/simulations/revoked_session")
    page = admin.get("/incidents?severity=high&status=open&q=revoked")
    assert page.status_code == 200 and b"Revoked session reuse" in page.data
    inc = db_row(app, "SELECT id FROM incidents ORDER BY id LIMIT 1")["id"]
    detail = api(admin, "get", f"/api/incidents/{inc}").get_json()
    assert detail["ok"] and detail["incident"]["id"] == inc
    assert api(admin, "post", f"/api/incidents/{inc}/review").get_json()["ok"]
    assert api(admin, "post", f"/api/incidents/{inc}/review").status_code == 409


def test_session_monitor_revoke_and_search(app, admin):
    assert b"alice" in admin.get("/sessions?q=alice").data
    other = app.test_client()
    from conftest import login
    login(other, "alice")
    sid = db_row(app, "SELECT id FROM sessions WHERE status='active' ORDER BY id LIMIT 1")["id"]
    r = api(admin, "post", f"/api/sessions/{sid}/revoke")
    assert r.get_json()["ok"]


def test_pdf_report_is_generated(app, admin):
    api(admin, "post", "/api/simulations/run-all")
    r = admin.get("/reports/download?range=all")
    assert r.status_code == 200 and r.mimetype == "application/pdf" and r.data.startswith(b"%PDF")
    assert len(r.data) > 3000
    assert db_count(app, "SELECT COUNT(*) FROM security_events WHERE event_type='REPORT_GENERATED'") == 1


def test_csv_export_and_threat_scan(app, admin):
    api(admin, "post", "/api/simulations/token_replay")
    csv = admin.get("/events/export.csv")
    assert csv.status_code == 200 and b"REPLAY_DETECTED" in csv.data
    scan = api(admin, "post", "/api/threats/scan").get_json()
    assert scan["ok"] and "findings" in scan


@pytest.mark.parametrize("path", ["/", "/?range=24h", "/sessions", "/history", "/history?tab=logins", "/devices",
                                  "/lab", "/threats", "/incidents", "/events", "/reports", "/settings", "/profile"])
def test_every_page_renders_for_admin(app, admin, path):
    api(admin, "post", "/api/simulations/run-all") if path in ("/", "/incidents", "/events") else None
    r = admin.get(path)
    assert r.status_code == 200, path
    assert b"Session Armor" in r.data and b"Traceback" not in r.data


def test_sidebar_has_five_primary_sections_with_live_routes(admin):
    response = admin.get("/")
    html = response.get_data(as_text=True)
    nav = re.search(r"<nav>(.*?)</nav>", html, re.DOTALL)
    assert nav
    links = re.findall(r'<a class="side-link[^"]*" href="([^"]+)".*?<span>(.*?)</span>', nav.group(1), re.DOTALL)
    assert links == [
        ("/", "Dashboard"),
        ("/protection", "Protection"),
        ("/incidents", "Security Alerts"),
        ("/events", "Activity History"),
        ("/settings", "Settings"),
    ]
    for path, _label in links:
        assert admin.get(path).status_code == 200


def test_login_and_register_pages_render(client):
    for path in ("/login", "/register"):
        r = client.get(path)
        assert r.status_code == 200 and b"Session Armor" in r.data
    assert client.get("/missing-page").status_code == 404


def test_settings_validation_and_effect(app, admin):
    from conftest import page_csrf
    bad = admin.post("/settings", data={"csrf_token": page_csrf(admin, "/settings"), "session_lifetime_minutes": "99999",
                                        "idle_timeout_minutes": "30", "nonce_window_seconds": "60", "burst_threshold": "5",
                                        "burst_window_minutes": "5", "log_context_changes": "1"})
    assert bad.status_code == 200 and b"Must be between" in bad.data
    ok = admin.post("/settings", data={"csrf_token": page_csrf(admin, "/settings"), "session_lifetime_minutes": "120",
                                       "idle_timeout_minutes": "30", "nonce_window_seconds": "45", "burst_threshold": "5",
                                       "burst_window_minutes": "5", "log_context_changes": "1"})
    assert ok.status_code == 302
    assert db_row(app, "SELECT value FROM settings WHERE key='nonce_window_seconds'")["value"] == "45"


def test_profile_password_change_revokes_other_sessions(app, admin):
    from conftest import PASSWORD, login, page_csrf
    other = app.test_client()
    login(other, "alice")
    r = admin.post("/profile/password", data={"csrf_token": page_csrf(admin, "/profile"), "current_password": PASSWORD,
                                              "new_password": "N3w!Passw0rdXYZ", "confirm_password": "N3w!Passw0rdXYZ"})
    assert r.status_code == 302
    assert other.get("/api/devices").status_code == 401        # other session was signed out
    assert admin.get("/api/devices").status_code == 200        # current one stays
