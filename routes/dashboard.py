"""Main dashboard and its JSON feed."""
from flask import Blueprint, g, jsonify, render_template, request

from routes.helpers import login_required, scope_user_id
from security import protection
from security.stats import RANGE_LABELS, collect_stats, normalize_range

bp = Blueprint("dashboard", __name__)


def _params():
    return normalize_range(request.args.get("range")), request.args.get("sim", "0") != "0"


@bp.get("/")
@login_required
def index():
    range_key, include_sim = _params()
    data = collect_stats(scope_user_id(), include_sim, range_key)
    return render_template("dashboard.html", data=data, include_sim=include_sim, ranges=RANGE_LABELS,
                           range_key=range_key, protection_status=protection.build_status(g.user, g.session))


@bp.get("/api/dashboard/stats")
@login_required
def stats():
    range_key, include_sim = _params()
    return jsonify(ok=True, data=collect_stats(scope_user_id(), include_sim, range_key))
