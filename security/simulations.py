"""
Attack Simulation Lab engine.

SAFETY: every simulation runs ONLY against this application, in-process, using
Flask's test client. It creates throw-away "test" sessions, devices and keys for
the signed-in user, sends hostile-looking requests to SessionArmor - Session Hijacking Defense System's own
endpoints, and reads back what the real security code decided. No network
connection is opened and no third-party system is touched.

Nothing here fakes a result: each verdict comes from the HTTP status and JSON
code returned by the real endpoints, and the detection evidence is read back
from the security_events / incidents tables.
"""
from __future__ import annotations

import base64
import json
import time
from datetime import timedelta

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from flask import current_app, g, request

from database import db_all, db_exec, db_one, get_setting
from security import device_verification, session_manager
from security.security_utils import canonical_request, challenge_message, random_token, ts, utcnow

ATTACKER_IP = "198.51.100.23"  # RFC 5737 documentation address: never routable on the internet
ATTACKER_UA = "SessionArmor-Lab/attacker-simulation"
VICTIM_IP = "127.0.0.1"
VICTIM_UA = "SessionArmor-Lab/victim-browser"
SECURE_PATH = "/api/secure/ping"
BODY = b'{"lab":true}'


class Lab:
    """Fixtures + request helpers for one simulation run."""

    def __init__(self, user):
        self.app = current_app._get_current_object()
        self.user = user
        self.client = self.app.test_client(use_cookies=False)
        self.cookie = self.app.config["COOKIE_NAME"]
        self.steps: list[dict] = []
        self.session_ids: list[int] = []
        self.device_ids: list[int] = []

    # ---------------------------------------------------------------- crypto
    @staticmethod
    def keypair():
        return ec.generate_private_key(ec.SECP256R1())

    @staticmethod
    def public_b64(key) -> str:
        der = key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        return base64.b64encode(der).decode("ascii")

    @staticmethod
    def sign(key, message: bytes) -> str:
        r, s = decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA256())))
        return base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode("ascii")

    def proof(self, key, device_uid: str, *, stamp: int | None = None, nonce: str | None = None,
              body: bytes = BODY, path: str = SECURE_PATH) -> dict:
        stamp = str(int(utcnow().timestamp()) if stamp is None else stamp)
        nonce = nonce or random_token(18)
        sig = self.sign(key, canonical_request("POST", path, stamp, nonce, body))
        return {"X-SA-Device": device_uid, "X-SA-Timestamp": stamp, "X-SA-Nonce": nonce, "X-SA-Signature": sig}

    # -------------------------------------------------------------- fixtures
    def new_session(self):
        row, token = session_manager.create_session(
            self.user["id"], ip=VICTIM_IP, user_agent=VICTIM_UA, is_test=True)
        self.session_ids.append(row["id"])
        return row, token

    def bind_device(self, key, session_row, name="Lab Victim Device"):
        """Register a test device and bind the session to it via the REAL challenge flow."""
        res = device_verification.register_device(
            self.user["id"], name, "Lab Simulation", self.public_b64(key), is_test=True)
        device = res.device
        self.device_ids.append(device["id"])
        ch = device_verification.issue_challenge(device, session_row)
        sig = self.sign(key, challenge_message(ch.extra["challenge_id"], ch.extra["challenge"]))
        out = device_verification.verify_challenge(session_row, device, ch.extra["challenge_id"], sig)
        if not out.ok:  # pragma: no cover - would indicate a bug in the verifier itself
            raise RuntimeError("Lab setup failed: " + out.message)
        return out.device

    # --------------------------------------------------------------- requests
    def fire(self, actor: str, action: str, token: str, headers: dict | None = None, *, expect_code: str | None,
             path: str = SECURE_PATH, method: str = "POST", body: bytes = BODY, attacker: bool = True,
             csrf: str | None = None, real: bool = False) -> dict:
        """Send one real request through the full app pipeline and record the outcome.

        attacker=True  -> comes from the documentation-range attacker address
        real=True      -> comes from the signed-in presenter's own browser (used for the revoke call)
        otherwise      -> comes from the simulated victim browser
        """
        if attacker:
            ip, ua = ATTACKER_IP, ATTACKER_UA
        elif real:
            ip, ua = request.remote_addr or VICTIM_IP, request.headers.get("User-Agent") or VICTIM_UA
        else:
            ip, ua = VICTIM_IP, VICTIM_UA
        hdrs = {"Cookie": f"{self.cookie}={token}", "Content-Type": "application/json", "User-Agent": ua}
        if csrf:
            hdrs["X-CSRF-Token"] = csrf
        hdrs.update(headers or {})
        # A fresh app context keeps this nested request's `g` separate from the outer request's.
        with self.app.app_context():
            resp = self.client.open(path, method=method, data=body, headers=hdrs,
                                    environ_overrides={"REMOTE_ADDR": ip})
        data = resp.get_json(silent=True) or {}
        code = data.get("code") if not data.get("ok") else "OK"
        accepted = bool(data.get("ok")) and resp.status_code < 400
        passed = accepted if expect_code is None else (not accepted and code == expect_code)
        step = {
            "actor": actor, "action": action, "request": f"{method} {path}", "http_status": resp.status_code,
            "code": code or "UNKNOWN", "message": data.get("message", ""), "accepted": accepted,
            "expected": "accepted (HTTP 200)" if expect_code is None else f"rejected as {expect_code}",
            "passed": passed,
            # A "hostile" step is an attack attempt that MUST be refused. A step the attacker is allowed to make
            # (expect_code=None, e.g. asking for a challenge) is not an attack that got through.
            "hostile": attacker and expect_code is not None,
        }
        self.steps.append(step)
        return step

    def check(self, actor: str, action: str, passed: bool, message: str) -> None:
        self.steps.append({"actor": actor, "action": action, "request": "database check", "http_status": 0,
                           "code": "CHECK", "message": message, "accepted": False,
                           "expected": "evidence present", "passed": passed, "hostile": False})

    # ---------------------------------------------------------------- cleanup
    def cleanup(self) -> None:
        for sid in self.session_ids:
            session_manager.revoke_session(sid, reason="lab cleanup", record=False)
        if self.device_ids:
            marks = ",".join("?" for _ in self.device_ids)
            db_exec(f"DELETE FROM devices WHERE id IN ({marks})", self.device_ids)

    # --------------------------------------------------------------- evidence
    def evidence(self) -> tuple[list, list]:
        if not self.session_ids:
            return [], []
        marks = ",".join("?" for _ in self.session_ids)
        events = db_all(f"SELECT event_type, severity FROM security_events WHERE outcome = 'blocked' "
                        f"AND session_id IN ({marks})", self.session_ids)
        incidents = db_all(f"SELECT id, incident_type, severity, occurrences FROM incidents "
                           f"WHERE session_id IN ({marks}) ORDER BY id", self.session_ids)
        return events, incidents


# ===================================================================== scenarios
def _sim_session_replay(lab: Lab) -> str:
    key = lab.keypair()
    sess, token = lab.new_session()
    dev = lab.bind_device(key, sess)
    lab.fire("Legitimate browser", "Signed request from the real device (control)", token,
             lab.proof(key, dev["device_uid"]), expect_code=None, attacker=False)
    lab.fire("Attacker", "Reuses the stolen session cookie only", token, None,
             expect_code="DEVICE_PROOF_MISSING")
    attacker_key = lab.keypair()
    lab.fire("Attacker", "Reuses cookie and claims the victim's device with a self-made signature", token,
             lab.proof(attacker_key, dev["device_uid"]), expect_code="INVALID_DEVICE_PROOF")
    return ("A stolen session cookie is replayed from a different machine. A normal cookie-only session would accept "
            "it. SessionArmor - Session Hijacking Defense System binds the session to a device key: the cookie alone has no device proof, and a "
            "signature made with the wrong key fails verification against the registered public key.")


def _sim_unauthorized_device(lab: Lab) -> str:
    victim_key = lab.keypair()
    s0, _t0 = lab.new_session()
    dev = lab.bind_device(victim_key, s0)            # the victim's real, verified device
    s1, stolen = lab.new_session()                    # a second session that has no verified device yet
    attacker_key = lab.keypair()
    lab.fire("Attacker", "Tries to enrol its own device key without the account password", stolen,
             {"Content-Type": "application/json"}, expect_code="REAUTH_FAILED",
             path="/api/devices/register", body=json.dumps(
                 {"name": "Attacker box", "browser": "Lab", "public_key": lab.public_b64(attacker_key),
                  "password": "wrong-password-guess"}).encode(), csrf=s1["csrf_token"])
    lab.fire("Attacker", "Presents an unregistered device id with its own signature", stolen,
             lab.proof(attacker_key, "dev_" + random_token(9)), expect_code="DEVICE_UNREGISTERED")
    ch = lab.fire("Attacker", "Requests a verification challenge for the victim's device", stolen, None,
                  expect_code=None, path=f"/api/devices/{dev['device_uid']}/challenge", body=b"{}",
                  csrf=s1["csrf_token"])
    challenge = (db_one("SELECT challenge_id, challenge FROM verification_challenges WHERE session_id = ? "
                        "ORDER BY id DESC", (s1["id"],)))
    if challenge:
        sig = lab.sign(attacker_key, challenge_message(challenge["challenge_id"], challenge["challenge"]))
        lab.fire("Attacker", "Answers the challenge with the wrong private key", stolen, None,
                 expect_code="INVALID_DEVICE_PROOF", path=f"/api/devices/{dev['device_uid']}/verify",
                 body=json.dumps({"challenge_id": challenge["challenge_id"], "signature": sig}).encode(),
                 csrf=s1["csrf_token"])
    else:  # pragma: no cover
        lab.check("Server", "Challenge was issued", False, "No challenge row found")
    lab.fire("Attacker", "Uses the victim's device id on a session that never verified it", stolen,
             lab.proof(attacker_key, dev["device_uid"]), expect_code="DEVICE_NOT_BOUND")
    return ("An attacker holding a session cookie tries to introduce or impersonate a device. Enrolling a device "
            "needs the account password (step-up check), unknown device ids are refused, a challenge signed with "
            "the wrong private key fails, and a session that never completed verification stays unbound.")


def _sim_token_replay(lab: Lab) -> str:
    key = lab.keypair()
    sess, token = lab.new_session()
    dev = lab.bind_device(key, sess)
    captured = lab.proof(key, dev["device_uid"])
    lab.fire("Legitimate browser", "Signed request with a fresh nonce (attacker records it)", token, captured,
             expect_code=None, attacker=False)
    lab.fire("Attacker", "Replays the identical captured request", token, captured, expect_code="REPLAY_DETECTED")
    lab.fire("Attacker", "Replays it a second time", token, captured, expect_code="REPLAY_DETECTED")
    return ("A valid signed request is captured on the network and re-sent unchanged. The signature is genuine, so "
            "only the nonce store can stop it: each nonce is accepted once, enforced by a UNIQUE database "
            "constraint, so later copies are rejected and logged.")


def _sim_expired_session(lab: Lab) -> str:
    key = lab.keypair()
    sess, token = lab.new_session()
    dev = lab.bind_device(key, sess)
    lab.fire("Legitimate browser", "Signed request while the session is still valid (control)", token,
             lab.proof(key, dev["device_uid"]), expect_code=None, attacker=False)
    db_exec("UPDATE sessions SET expires_at = ? WHERE id = ?", (ts(utcnow() - timedelta(minutes=5)), sess["id"]))
    lab.fire("Attacker", "Uses the session after its lifetime ended (valid signature included)", token,
             lab.proof(key, dev["device_uid"]), expect_code="SESSION_EXPIRED")
    return ("A session credential is used after its absolute lifetime ended. The server checks the expiry stored "
            "in its own database on every request, so even a correctly signed request is refused and the "
            "session is marked expired. Expiry is normal user behaviour, so it is logged without an incident.")


def _sim_revoked_session(lab: Lab) -> str:
    key = lab.keypair()
    sess, token = lab.new_session()
    dev = lab.bind_device(key, sess)
    lab.fire("Legitimate browser", "Signed request before revocation (control)", token,
             lab.proof(key, dev["device_uid"]), expect_code=None, attacker=False)
    real_token = request.cookies.get(lab.cookie, "")
    lab.fire("Administrator", "Revokes the session through the real revoke endpoint", real_token, None,
             expect_code=None, path=f"/api/sessions/{sess['id']}/revoke", body=b"{}", attacker=False,
             real=True, csrf=g.session["csrf_token"])
    lab.fire("Attacker", "Reuses the revoked session cookie", token, lab.proof(key, dev["device_uid"]),
             expect_code="SESSION_REVOKED_REUSE")
    return ("After an administrator revokes a session, the cookie must stop working immediately. Revocation is a "
            "server-side status change, so the old cookie is rejected on the very next request and the reuse is "
            "recorded as a high-severity incident.")


def _sim_stale_request(lab: Lab) -> str:
    key = lab.keypair()
    sess, token = lab.new_session()
    dev = lab.bind_device(key, sess)
    window = get_setting("nonce_window_seconds")
    lab.fire("Legitimate browser", "Fresh signed request (control)", token, lab.proof(key, dev["device_uid"]),
             expect_code=None, attacker=False)
    old = int(utcnow().timestamp()) - (window + 300)
    lab.fire("Attacker", "Sends an old, genuinely signed request captured earlier", token,
             lab.proof(key, dev["device_uid"], stamp=old), expect_code="REQUEST_EXPIRED")
    future = int(utcnow().timestamp()) + (window + 300)
    lab.fire("Attacker", "Sends a request dated in the future", token,
             lab.proof(key, dev["device_uid"], stamp=future), expect_code="REQUEST_EXPIRED")
    return (f"Signed requests are only valid inside a +/-{window}s window. Old captures, and requests with forged "
            "future timestamps, are rejected before the nonce store is even consulted, which also keeps that "
            "table small.")


def _sim_request_burst(lab: Lab) -> str:
    key = lab.keypair()
    sess, token = lab.new_session()
    lab.bind_device(key, sess)
    threshold = get_setting("burst_threshold")
    for i in range(threshold):
        lab.fire("Attacker", f"Probe {i + 1} of {threshold}: cookie without device proof", token, None,
                 expect_code="DEVICE_PROOF_MISSING")
    bursts = db_all("SELECT id FROM security_events WHERE event_type = 'SUSPICIOUS_BURST' AND session_id = ?",
                    (sess["id"],))
    lab.check("Detection engine", "Burst detector raised an incident", bool(bursts),
              f"{len(bursts)} SUSPICIOUS_BURST event(s) recorded for the session")
    return (f"A rapid series of rejected requests ({threshold} within the configured window) is a pattern worth "
            "escalating even if each request was blocked. The detection engine counts blocked events per session "
            "and opens one 'Suspicious request pattern' incident when the threshold is reached.")


SIMULATIONS = {
    "session_replay": {"name": "Session Replay", "icon": "bi-arrow-repeat", "label": "BLOCKED", "core": True,
                       "short": "Reuse a stolen session cookie from another machine.", "runner": _sim_session_replay},
    "unauthorized_device": {"name": "Unauthorized Device", "icon": "bi-pc-display-horizontal", "label": "REJECTED",
                            "core": True, "short": "Act from a device that was never registered or verified.",
                            "runner": _sim_unauthorized_device},
    "token_replay": {"name": "Token Replay", "icon": "bi-repeat-1", "label": "DETECTED", "core": True,
                     "short": "Re-send a captured, validly signed request.", "runner": _sim_token_replay},
    "expired_session": {"name": "Expired Session", "icon": "bi-hourglass-bottom", "label": "REJECTED", "core": True,
                        "short": "Use a session after its lifetime ended.", "runner": _sim_expired_session},
    "revoked_session": {"name": "Revoked Session", "icon": "bi-slash-circle", "label": "BLOCKED", "core": True,
                        "short": "Reuse a session an administrator revoked.", "runner": _sim_revoked_session},
    "stale_request": {"name": "Stale Request (Expired Nonce Window)", "icon": "bi-clock-history",
                      "label": "REJECTED", "core": False,
                      "short": "Send old or future-dated signed requests.", "runner": _sim_stale_request},
    "request_burst": {"name": "Suspicious Request Pattern", "icon": "bi-lightning-charge", "label": "DETECTED",
                      "core": False, "short": "Probe repeatedly until the burst detector fires.",
                      "runner": _sim_request_burst},
}


def run_simulation(key: str, user) -> dict:
    """Run one scenario, persist the result and return it as a dict."""
    spec = SIMULATIONS[key]
    lab = Lab(user)
    started = time.perf_counter()
    try:
        technique = spec["runner"](lab)
        events, incidents = lab.evidence()  # read the detection evidence before cleanup
    finally:
        lab.cleanup()  # always revoke test sessions and delete test devices

    hostile = [s for s in lab.steps if s["hostile"] and s["code"] != "CHECK"]
    accepted_hostile = [s for s in hostile if s["accepted"]]
    all_passed = all(s["passed"] for s in lab.steps) and bool(lab.steps)

    if accepted_hostile:
        label, attack_status = "ATTACK SUCCEEDED", "Attempted - the hostile request was ACCEPTED (defence failure)"
    elif not all_passed:
        label, attack_status = "TEST FAILED", "Attempted - stopped, but the system did not behave as expected"
    else:
        label, attack_status = spec["label"], "Attempted - stopped by SessionArmor - Session Hijacking Defense System"

    codes = sorted({s["code"] for s in hostile})
    statuses = sorted({str(s["http_status"]) for s in hostile})
    if hostile and not accepted_hostile:
        prevention = (f"Prevented: all {len(hostile)} hostile request(s) were refused "
                      f"(HTTP {', '.join(statuses)}; reasons {', '.join(codes)}).")
    elif hostile:
        prevention = "FAILED: at least one hostile request was accepted."
    else:  # pragma: no cover
        prevention = "No hostile request was sent."

    if incidents:
        names = "; ".join(f"INC-{i['id']:04d} {i['incident_type']} ({i['severity']})" for i in incidents)
        detection = f"Detected: {len(events)} blocked event(s) logged and {len(incidents)} incident(s) opened - {names}."
    elif events:
        detection = (f"Detected: {len(events)} blocked event(s) logged. No incident was opened because this event "
                     "type is treated as normal behaviour.")
    else:
        detection = "NOT DETECTED: no security event was recorded."

    observed = " ".join(f"[{i + 1}] {s['action']} -> {s['code']} (HTTP {s['http_status']})."
                        for i, s in enumerate(lab.steps) if s["code"] != "CHECK")
    explanation = f"{technique} Observed: {observed}"
    duration_ms = int((time.perf_counter() - started) * 1000)
    created = ts()
    result_id = db_exec(
        """INSERT INTO simulation_results
           (user_id, sim_key, name, attack_status, detection_result, prevention_result, outcome_label,
            test_passed, explanation, steps_json, duration_ms, created_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
        (user["id"], key, spec["name"], attack_status, detection, prevention, label,
         1 if (all_passed and not accepted_hostile) else 0, explanation, json.dumps(lab.steps), duration_ms, created))
    return {
        "id": result_id, "key": key, "name": spec["name"], "attack_status": attack_status,
        "detection_result": detection, "prevention_result": prevention, "label": label,
        "test_passed": bool(all_passed and not accepted_hostile), "explanation": explanation,
        "steps": lab.steps, "duration_ms": duration_ms, "created_at": created,
        "incident_ids": [i["id"] for i in incidents],
    }
