"""Small authenticated WireGuard peer control plane for SessionArmor.

Run on a dedicated VPS. It requires the wg userspace utility and NET_ADMIN.
The Flask application never runs this control plane on Render.
"""
import os
import subprocess

from flask import Flask, jsonify, request

app = Flask(__name__)
TOKEN = os.environ["SESSIONARMOR_WG_CONTROL_TOKEN"]
INTERFACE = os.environ.get("SESSIONARMOR_WG_INTERFACE", "wg0")


def authorized() -> bool:
    return request.headers.get("Authorization") == "Bearer " + TOKEN


@app.post("/v1/peers")
def add_peer():
    if not authorized():
        return jsonify(ok=False), 401
    body = request.get_json(silent=True) or {}
    public_key = str(body.get("public_key") or "")
    address = str(body.get("address") or "")
    if (len(public_key) < 40 or not address.startswith("10.66.0.") or
            "/" not in address):
        return jsonify(ok=False, code="VALIDATION"), 400
    subprocess.run(["wg", "set", INTERFACE, "peer", public_key, "allowed-ips", address],
                   check=True)
    return jsonify(ok=True)


@app.delete("/v1/peers")
def remove_peer():
    if not authorized():
        return jsonify(ok=False), 401
    public_key = str((request.get_json(silent=True) or {}).get("public_key") or "")
    if len(public_key) < 40:
        return jsonify(ok=False, code="VALIDATION"), 400
    subprocess.run(["wg", "set", INTERFACE, "peer", public_key, "remove"], check=True)
    return jsonify(ok=True)
