"""Security report data gathering and PDF rendering (ReportLab)."""
from __future__ import annotations

from datetime import timedelta
from io import BytesIO
from pathlib import Path

from flask import current_app
from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.shapes import Drawing
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import Image, KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from database import db_all, db_count
from security import stats as stats_mod
from security.security_utils import mask_session_id, to_local, ts, utcnow

NAVY = colors.HexColor("#182334")
SLATE = colors.HexColor("#243449")
BLUE = colors.HexColor("#3F7FD0")
CYAN = colors.HexColor("#2E9FB0")
INK = colors.HexColor("#1D2A3A")
MUTED = colors.HexColor("#5C6C80")
ZEBRA = colors.HexColor("#F1F5FA")
LINE = colors.HexColor("#D3DCE6")
SEV_COLORS = {"info": "#7C8CA1", "low": "#3F7FD0", "medium": "#C98A12", "high": "#C94F4F", "critical": "#9B1C31"}


def gather_report_data(user_id: int | None, range_key: str, include_sim: bool = True) -> dict:
    """Collect everything the report needs, scoped to the user (admins see all)."""
    range_key = stats_mod.normalize_range(range_key)
    s = stats_mod.collect_stats(user_id, include_sim, range_key)
    since = stats_mod._since(range_key)
    clause = ["1=1"]
    args: list = []
    if user_id is not None:
        clause.append("user_id = ?")
        args.append(user_id)
    if not include_sim:
        clause.append("is_simulated = 0")
    inc_where = " AND ".join(clause)
    inc_args = list(args)
    if since:
        inc_where += " AND created_at >= ?"
        inc_args.append(since)

    incidents = [dict(r) for r in db_all(
        f"""SELECT i.id, i.incident_type, i.severity, i.status, i.occurrences, i.created_at, i.is_simulated,
                   s.public_id AS public_id
            FROM incidents i LEFT JOIN sessions s ON s.id = i.session_id
            WHERE {inc_where.replace('user_id', 'i.user_id').replace('is_simulated', 'i.is_simulated').replace('created_at', 'i.created_at')}
            ORDER BY i.id DESC LIMIT 25""", inc_args)]
    by_sev = {r["severity"]: r["n"] for r in db_all(
        f"SELECT severity, COUNT(*) AS n FROM incidents WHERE {inc_where} GROUP BY severity", inc_args)}
    by_status = {r["status"]: r["n"] for r in db_all(
        f"SELECT status, COUNT(*) AS n FROM incidents WHERE {inc_where} GROUP BY status", inc_args)}

    sess_where, sess_args = ["is_test = 0"], []
    if user_id is not None:
        sess_where.append("user_id = ?")
        sess_args.append(user_id)
    if since:
        sess_where.append("created_at >= ?")
        sess_args.append(since)
    sw = " AND ".join(sess_where)
    sess_status = {r["status"]: r["n"] for r in db_all(
        f"SELECT status, COUNT(*) AS n FROM sessions WHERE {sw} GROUP BY status", sess_args)}
    bound = db_count(
        f"SELECT COUNT(*) FROM sessions WHERE {sw} AND status='active' AND device_id IS NOT NULL", sess_args)
    unbound_active = db_count(
        f"SELECT COUNT(*) FROM sessions WHERE {sw} AND status='active' AND expires_at > ? AND device_id IS NULL",
        [*sess_args, ts()])
    recent_sessions = [dict(r) for r in db_all(
        f"""SELECT s.public_id, s.created_at, s.last_activity, s.status, s.expires_at, u.username, d.name AS device_name
            FROM sessions s JOIN users u ON u.id = s.user_id LEFT JOIN devices d ON d.id = s.device_id
            WHERE {sw.replace('is_test', 's.is_test').replace('user_id', 's.user_id').replace('created_at', 's.created_at')}
            ORDER BY s.id DESC LIMIT 15""", sess_args)]

    la_where, la_args = ["1=1"], []
    if user_id is not None:
        la_where.append("user_id = ?")
        la_args.append(user_id)
    if since:
        la_where.append("created_at >= ?")
        la_args.append(since)
    la = " AND ".join(la_where)
    logins_ok = db_count(f"SELECT COUNT(*) FROM login_activity WHERE {la} AND success = 1", la_args)
    logins_bad = db_count(f"SELECT COUNT(*) FROM login_activity WHERE {la} AND success = 0", la_args)

    simulations = stats_mod.latest_simulations(user_id)
    data = {
        "range_key": range_key, "range_label": s["range_label"], "stats": s, "incidents": incidents,
        "incidents_by_severity": by_sev, "incidents_by_status": by_status, "session_status": sess_status,
        "sessions_bound": bound, "sessions_unbound_active": unbound_active, "recent_sessions": recent_sessions,
        "logins_ok": logins_ok, "logins_failed": logins_bad, "simulations": simulations,
    }
    data["recommendations"] = build_recommendations(data)
    return data


def build_recommendations(d: dict) -> list[str]:
    """Recommendations that react to the real numbers in the database."""
    c = d["stats"]["cards"]
    out: list[str] = []
    if c["open_incidents"]:
        out.append(f"Review the {c['open_incidents']} open incident(s) in the Incident Center and revoke any session "
                   "that is still active.")
    if c["registered_devices"] == 0:
        out.append("No device is registered. Register and verify at least one browser so sessions can be bound to a "
                   "device key.")
    if d["sessions_unbound_active"]:
        out.append(f"{d['sessions_unbound_active']} active session(s) are not bound to a verified device. Verify the "
                   "device on the Devices page, or revoke those sessions.")
    if d["logins_failed"] >= 5:
        out.append(f"{d['logins_failed']} failed sign-ins were recorded in this period. Check for password guessing "
                   "and keep account lockout enabled.")
    if not d["simulations"]:
        out.append("No attack simulation has been run yet. Run the Attack Simulation Lab to validate the defences.")
    elif any(not s["test_passed"] for s in d["simulations"]):
        out.append("At least one simulation did not pass. Investigate the failing scenario before relying on that control.")
    out += [
        "Serve the application only over HTTPS and set SA_ENV=production so the session cookie carries the Secure flag.",
        "Keep SA_SECRET_KEY private and rotate it if it is ever exposed (rotation signs everyone out).",
        "Back up the MySQL database and review the Security Event Logs regularly.",
        "Remember the limits: device keys protect against stolen cookies and replayed traffic, not against malware "
        "running inside a trusted browser or an already-compromised computer.",
    ]
    return out


# ------------------------------------------------------------------- PDF rendering
def _styles():
    base = dict(fontName="Helvetica", textColor=INK, alignment=TA_LEFT)
    return {
        "title": ParagraphStyle("title", fontName="Helvetica-Bold", fontSize=24, leading=28, textColor=colors.white),
        "subtitle": ParagraphStyle("subtitle", fontName="Helvetica", fontSize=10.5, leading=14,
                                   textColor=colors.HexColor("#C9D6E6")),
        "h2": ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=13.5, leading=17, textColor=SLATE,
                             spaceBefore=14, spaceAfter=6),
        "body": ParagraphStyle("body", fontSize=9.5, leading=13.5, **base),
        "small": ParagraphStyle("small", fontName="Helvetica", fontSize=8.2, leading=10.5, textColor=MUTED),
        "cell": ParagraphStyle("cell", fontName="Helvetica", fontSize=8.4, leading=10.4, textColor=INK),
        "cellb": ParagraphStyle("cellb", fontName="Helvetica-Bold", fontSize=8.4, leading=10.4, textColor=INK),
        "th": ParagraphStyle("th", fontName="Helvetica-Bold", fontSize=8.4, leading=10.4, textColor=colors.white),
        "bullet": ParagraphStyle("bullet", fontSize=9.5, leading=13.5, leftIndent=12, bulletIndent=0, **base),
    }


def _table(rows, col_widths, st, header=True):
    data = []
    for r_index, row in enumerate(rows):
        style = st["th"] if header and r_index == 0 else st["cell"]
        data.append([c if not isinstance(c, str) else Paragraph(c, style) for c in row])
    t = Table(data, colWidths=col_widths, repeatRows=1 if header else 0)
    cmds = [
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE),
        ("TOPPADDING", (0, 0), (-1, -1), 4.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 4.5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]
    if header:
        cmds += [("BACKGROUND", (0, 0), (-1, 0), SLATE)]
        for i in range(1, len(data)):
            if i % 2 == 0:
                cmds.append(("BACKGROUND", (0, i), (-1, i), ZEBRA))
    t.setStyle(TableStyle(cmds))
    return t


def _esc(text) -> str:
    return str(text if text is not None else "-").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def build_pdf(data: dict, user, generated_by: str) -> bytes:
    off = current_app.config["DISPLAY_UTC_OFFSET_MINUTES"]
    local = lambda v: to_local(v, off, "%d %b %Y %H:%M")
    st = _styles()
    s = data["stats"]
    c = s["cards"]
    generated = to_local(ts(), off, "%d %B %Y, %H:%M")
    width = A4[0] - 36 * mm

    story = []
    # ---- cover banner
    logo_file = Path(current_app.root_path) / "static" / "images" / "logo-512.png"
    logo = Image(str(logo_file), 17 * mm, 17 * mm) if logo_file.exists() else ""
    title_cells = [
        Paragraph('Session<font color="#19D3F3">Armor</font> - Session Hijacking Defense System', st["title"]),
        Paragraph("Security Report", st["subtitle"]),
        Paragraph(f"Period: {_esc(data['range_label'])} &nbsp;|&nbsp; Generated: {generated} "
                  f"(UTC{off // 60:+d}:{abs(off) % 60:02d}) &nbsp;|&nbsp; By: {_esc(generated_by)}", st["subtitle"]),
    ]
    banner = Table([[logo, title_cells]], colWidths=[26 * mm, width - 26 * mm])
    banner.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), NAVY), ("LEFTPADDING", (0, 0), (0, 0), 14),
                                ("LEFTPADDING", (1, 0), (1, 0), 4), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                                ("TOPPADDING", (0, 0), (-1, -1), 14), ("BOTTOMPADDING", (0, 0), (-1, -1), 14),
                                ("LINEBELOW", (0, -1), (-1, -1), 3, BLUE)]))
    story += [banner, Spacer(1, 10)]

    status_text = f"<b>Current security status: {_esc(s['status']['label'])}.</b> {_esc(s['status']['text'])}"
    story += [Paragraph(status_text, st["body"])]

    # ---- 1. statistics
    story.append(Paragraph("1. Security Statistics", st["h2"]))
    tiles = [["Active sessions", str(c["active_sessions"]), "Registered devices", str(c["registered_devices"])],
             ["Suspicious activities", str(c["suspicious_activities"]), "Blocked attempts", str(c["blocked_attempts"])],
             ["Total security events", str(c["total_events"]), "Open incidents", str(c["open_incidents"])]]
    t = Table([[Paragraph(r[0], st["cell"]), Paragraph(f"<b>{r[1]}</b>", st["cellb"]),
                Paragraph(r[2], st["cell"]), Paragraph(f"<b>{r[3]}</b>", st["cellb"])] for r in tiles],
              colWidths=[width * .31, width * .19, width * .31, width * .19])
    t.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.6, LINE), ("INNERGRID", (0, 0), (-1, -1), 0.3, LINE),
                           ("BACKGROUND", (0, 0), (0, -1), ZEBRA), ("BACKGROUND", (2, 0), (2, -1), ZEBRA),
                           ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
    story.append(t)
    story.append(Spacer(1, 8))

    sev = s["severity_breakdown"]
    chart = Drawing(width, 110)
    bc = VerticalBarChart()
    bc.x, bc.y, bc.width, bc.height = 36, 22, width - 60, 78
    bc.data = [[sev[k] for k in ("info", "low", "medium", "high", "critical")]]
    bc.categoryAxis.categoryNames = ["Info", "Low", "Medium", "High", "Critical"]
    bc.categoryAxis.labels.fontName = bc.valueAxis.labels.fontName = "Helvetica"
    bc.categoryAxis.labels.fontSize = bc.valueAxis.labels.fontSize = 8
    bc.valueAxis.valueMin = 0
    bc.valueAxis.valueMax = max(max(bc.data[0]), 1) + max(1, int(max(bc.data[0]) * 0.15))
    bc.valueAxis.visibleGrid, bc.valueAxis.gridStrokeColor = 1, LINE
    bc.bars[0].fillColor = BLUE
    for i, k in enumerate(("info", "low", "medium", "high", "critical")):
        bc.bars[(0, i)].fillColor = colors.HexColor(SEV_COLORS[k])
    bc.barLabelFormat, bc.barLabels.fontSize, bc.barLabels.nudge = "%d", 8, 7
    chart.add(bc)
    story += [Paragraph("Security events by severity", st["cellb"]), chart]

    if s["attack_breakdown"]:
        rows = [["Blocked event type", "Count"]] + [[_esc(a["label"]), str(a["count"])] for a in s["attack_breakdown"]]
        story += [Paragraph("Attack detection statistics (blocked events)", st["cellb"]), Spacer(1, 3),
                  _table(rows, [width * .8, width * .2], st)]

    # ---- 2. simulations
    story.append(Paragraph("2. Attack Simulation Results", st["h2"]))
    if data["simulations"]:
        rows = [["Simulation", "Result", "Test", "Detection", "Run at"]]
        for r in data["simulations"]:
            rows.append([_esc(r["name"]), _esc(r["outcome_label"]), "PASS" if r["test_passed"] else "FAIL",
                         _esc(r["detection_result"]), local(r["created_at"])])
        story.append(_table(rows, [width * .2, width * .13, width * .08, width * .39, width * .2], st))
        story.append(Paragraph("Simulations run only against this application, in a controlled local environment, "
                               "through its real endpoints. The latest run of each scenario is shown.", st["small"]))
    else:
        story.append(Paragraph("No simulations have been run yet.", st["body"]))

    # ---- 3. incidents
    story.append(Paragraph("3. Incident Summary", st["h2"]))
    sev_in = data["incidents_by_severity"]
    stat_in = data["incidents_by_status"]
    story.append(Paragraph(
        f"Incidents in period: <b>{sum(sev_in.values())}</b> "
        f"(critical {sev_in.get('critical', 0)}, high {sev_in.get('high', 0)}, medium {sev_in.get('medium', 0)}, "
        f"low {sev_in.get('low', 0)}). Open: <b>{stat_in.get('open', 0)}</b>, reviewed: "
        f"<b>{stat_in.get('reviewed', 0)}</b>.", st["body"]))
    if data["incidents"]:
        rows = [["ID", "Type", "Severity", "Status", "Session", "Detected"]]
        for i in data["incidents"]:
            rows.append([f"INC-{i['id']:04d}" + (" (sim)" if i["is_simulated"] else ""), _esc(i["incident_type"]),
                         _esc(i["severity"]).upper(), _esc(i["status"]), mask_session_id(i["public_id"]),
                         local(i["created_at"])])
        story += [Spacer(1, 4), _table(rows, [width * .15, width * .3, width * .11, width * .1, width * .14, width * .2], st)]

    # ---- 4. session activity
    story.append(Paragraph("4. Session Activity", st["h2"]))
    ss = data["session_status"]
    story.append(Paragraph(
        f"Sessions created in period: <b>{sum(ss.values())}</b> (active {ss.get('active', 0)}, revoked "
        f"{ss.get('revoked', 0)}, expired {ss.get('expired', 0)}). Active sessions bound to a verified device: "
        f"<b>{data['sessions_bound']}</b>; active without device binding: <b>{data['sessions_unbound_active']}</b>. "
        f"Successful sign-ins: <b>{data['logins_ok']}</b>; failed sign-ins: <b>{data['logins_failed']}</b>.", st["body"]))
    if data["recent_sessions"]:
        rows = [["Session", "User", "Device", "Created", "Status"]]
        for r in data["recent_sessions"]:
            rows.append([mask_session_id(r["public_id"]), _esc(r["username"]), _esc(r["device_name"] or "not bound"),
                         local(r["created_at"]), _esc(r["status"])])
        story += [Spacer(1, 4), _table(rows, [width * .18, width * .2, width * .24, width * .24, width * .14], st)]

    # ---- 5. recommendations
    story.append(Paragraph("5. Security Recommendations", st["h2"]))
    for rec in data["recommendations"]:
        story.append(Paragraph(_esc(rec), st["bullet"], bulletText="-"))

    story.append(Spacer(1, 10))
    story.append(Paragraph("This report summarises data recorded by SessionArmor - Session Hijacking Defense System. It is a project demonstration "
                           "and does not certify production readiness.", st["small"]))

    buf = BytesIO()

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(18 * mm, 10 * mm, "SessionArmor - Session Hijacking Defense System")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm,
                            bottomMargin=18 * mm, title="SessionArmor - Session Hijacking Defense System Security Report",
                            author="SessionArmor - Session Hijacking Defense System")
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()
