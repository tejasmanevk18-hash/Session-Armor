"""Attack Simulation Lab: runs scenarios against this application only."""
import json

from flask import Blueprint, g, jsonify, render_template

from database import db_all
from routes.helpers import api_error, login_required, scope_user_id
from security.simulations import SIMULATIONS, run_simulation
from security.stats import latest_simulations

bp = Blueprint("simulations", __name__)


def _history(limit=15):
    owner = scope_user_id()
    clause, args = ("WHERE user_id = ?", [owner]) if owner is not None else ("", [])
    rows = db_all(f"SELECT * FROM simulation_results {clause} ORDER BY id DESC LIMIT ?", [*args, limit])
    out = []
    for r in rows:
        d = dict(r)
        d["steps"] = json.loads(d.pop("steps_json"))
        out.append(d)
    return out


@bp.get("/lab")
@login_required
def lab():
    latest = {r["sim_key"]: r for r in latest_simulations(g.user["id"])}
    return render_template("attack_lab.html", simulations=SIMULATIONS, latest=latest, history=_history())


@bp.post("/api/simulations/run-all")
@login_required
def run_all():
    results = [run_simulation(key, g.user) for key in SIMULATIONS]
    return jsonify(ok=True, results=results)


@bp.post("/api/simulations/<key>")
@login_required
def run_one(key: str):
    if key not in SIMULATIONS:
        return api_error("NOT_FOUND", "Unknown simulation.", 404)
    return jsonify(ok=True, result=run_simulation(key, g.user))


@bp.get("/api/simulations/history")
@login_required
def history():
    return jsonify(ok=True, history=_history(30))
