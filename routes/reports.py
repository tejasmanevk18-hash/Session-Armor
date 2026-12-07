"""PDF security reports."""
from flask import Blueprint, Response, g, render_template, request

from routes.helpers import is_admin, login_required, scope_user_id
from security import detection_engine
from security.reporting import build_pdf, gather_report_data
from security.security_utils import utcnow
from security.stats import RANGE_LABELS, normalize_range

bp = Blueprint("reports", __name__)


@bp.get("/reports")
@login_required
def page():
    range_key = normalize_range(request.args.get("range", "7d"))
    data = gather_report_data(scope_user_id(), range_key)
    return render_template("reports.html", data=data, ranges=RANGE_LABELS, range_key=range_key)


@bp.get("/reports/download")
@login_required
def download():
    range_key = normalize_range(request.args.get("range", "7d"))
    data = gather_report_data(scope_user_id(), range_key)
    pdf = build_pdf(data, g.user, g.user["display_name"] or g.user["username"])
    detection_engine.record_security_event("REPORT_GENERATED", user_id=g.user["id"],
                                           detail=f"PDF report, period {data['range_label']}", check_burst=False)
    name = f"Session-Armor-Report-{utcnow().strftime('%Y%m%d-%H%M')}.pdf"
    return Response(pdf, mimetype="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})
