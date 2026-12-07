"""Security Event Logs and the Threat Detection Center."""
import csv
import io

from flask import Blueprint, Response, g, jsonify, render_template, request

from config import SETTINGS_SPEC
from database import db_all, db_count, get_all_settings, get_db
from routes.helpers import admin_required, is_admin, like, login_required, paginate, scope_user_id
from security import detection_engine, replay_protection, session_manager
from security.detection_engine import REASONS
from security.security_utils import ts, utcnow
from security.stats import RANGE_LABELS, collect_stats, normalize_range, threat_rule_stats

bp = Blueprint("events", __name__)

_SELECT = """
    SELECT e.*, u.username, s.public_id AS session_public_id
    FROM security_events e
    LEFT JOIN users u ON u.id = e.user_id
    LEFT JOIN sessions s ON s.id = e.session_id
"""
_COUNT = ("SELECT COUNT(*) FROM security_events e LEFT JOIN users u ON u.id = e.user_id "
          "LEFT JOIN sessions s ON s.id = e.session_id")


def _event_filters():
    severity = request.args.get("severity", "")
    outcome = request.args.get("outcome", "")
    etype = request.args.get("type", "")
    q = (request.args.get("q") or "").strip()[:60]
    include_sim = request.args.get("sim", "1") != "0"
    where, args = ["1=1"], []
    owner = scope_user_id()
    if owner is not None:
        where.append("e.user_id = ?")
        args.append(owner)
    if severity in ("info", "low", "medium", "high", "critical"):
        where.append("e.severity = ?")
        args.append(severity)
    if outcome in ("blocked", "allowed", "info"):
        where.append("e.outcome = ?")
        args.append(outcome)
    if etype in REASONS:
        where.append("e.event_type = ?")
        args.append(etype)
    if not include_sim:
        where.append("e.is_simulated = 0")
    if q:
        where.append("(e.title LIKE ? ESCAPE '\\' OR e.detail LIKE ? ESCAPE '\\' OR e.ip_address LIKE ? ESCAPE '\\' "
                     "OR u.username LIKE ? ESCAPE '\\' OR e.event_type LIKE ? ESCAPE '\\')")
        args += [like(q)] * 5
    return " AND ".join(where), args, {"severity": severity, "outcome": outcome, "type": etype, "q": q,
                                       "include_sim": include_sim}


@bp.get("/events")
@login_required
def logs():
    where, args, filters = _event_filters()
    rows, page = paginate(f"{_COUNT} WHERE {where}", f"{_SELECT} WHERE {where} ORDER BY e.id DESC", args,
                          request.args.get("page", 1, type=int), 25)
    return render_template("event_logs.html", events=rows, page=page, event_types=sorted(REASONS), **filters)


@bp.get("/events/export.csv")
@login_required
def export_csv():
    where, args, _ = _event_filters()
    rows = db_all(f"{_SELECT} WHERE {where} ORDER BY e.id DESC LIMIT 5000", args)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "time_utc", "type", "title", "severity", "outcome", "user", "ip", "simulated", "detail"])
    for r in rows:
        # Prefix cells that could be interpreted as spreadsheet formulas.
        detail = r["detail"] or ""
        if detail[:1] in ("=", "+", "-", "@"):
            detail = "'" + detail
        writer.writerow([r["id"], r["created_at"], r["event_type"], r["title"], r["severity"], r["outcome"],
                         r["username"] or "", r["ip_address"] or "", r["is_simulated"], detail])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="session-armor-events.csv"'})


# -------------------------------------------------------------------- Threat Center
SIGNALS = [
    ("Session validity", "bi-patch-check", ["SESSION_MALFORMED", "SESSION_UNKNOWN", "SESSION_SECRET_MISMATCH"],
     "Cookie format, identifier lookup and secret verifier check on every request."),
    ("Session expiration", "bi-hourglass-split", ["SESSION_EXPIRED", "SESSION_IDLE_TIMEOUT"],
     "Absolute lifetime and idle timeout enforced from the server-side record."),
    ("Device verification status", "bi-shield-check",
     ["DEVICE_NOT_BOUND", "DEVICE_UNREGISTERED", "DEVICE_MISMATCH", "DEVICE_REVOKED", "CHALLENGE_INVALID",
      "CHALLENGE_EXPIRED", "CHALLENGE_REUSED"],
     "Device must be registered, owned by the user, trusted and bound to the session."),
    ("Unexpected session reuse", "bi-person-exclamation",
     ["DEVICE_PROOF_MISSING", "CONTEXT_CHANGE", "SESSION_CONTEXT_MISMATCH"],
     "Cookie used without device proof; IP / browser changes logged as advisory signals only."),
    ("Invalid device proofs", "bi-pen", ["INVALID_DEVICE_PROOF"],
     "ECDSA signature does not verify against the registered public key."),
    ("Replayed requests", "bi-arrow-repeat", ["REPLAY_DETECTED", "REQUEST_EXPIRED", "REQUEST_MALFORMED"],
     "Nonce already used, or timestamp outside the allowed window."),
    ("Revoked session reuse", "bi-slash-circle", ["SESSION_REVOKED_REUSE"],
     "A session an administrator or user revoked is presented again."),
    ("Suspicious request patterns", "bi-lightning-charge", ["SUSPICIOUS_BURST"],
     "Many rejected requests in a short window against one session."),
]


@bp.get("/threats")
@login_required
def threats():
    include_sim = request.args.get("sim", "1") != "0"
    range_key = normalize_range(request.args.get("range", "7d"))
    owner = scope_user_id()
    hours = {"24h": 24, "7d": 168, "30d": 720, "all": None}[range_key]
    rule = threat_rule_stats(owner, include_sim, hours)
    signals = []
    for name, icon, codes, text in SIGNALS:
        signals.append({"name": name, "icon": icon, "text": text, "codes": codes,
                        "count": sum(rule["counts"].get(c, 0) for c in codes),
                        "last_seen": max([rule["last_seen"].get(c) or "" for c in codes]) or None})
    clause, args = ("AND user_id = ?", [owner]) if owner is not None else ("", [])
    sim_clause = "" if include_sim else "AND is_simulated = 0"
    since = ts(utcnow().replace(microsecond=0) - __import__("datetime").timedelta(hours=hours)) if hours else None
    time_clause, time_args = ("AND created_at >= ?", [since]) if since else ("", [])
    sources = db_all(
        f"""SELECT ip_address, COUNT(*) AS n, MAX(created_at) AS last_seen, SUM(is_simulated) AS sim_n
            FROM security_events WHERE outcome = 'blocked' AND ip_address IS NOT NULL
            {clause} {sim_clause} {time_clause} GROUP BY ip_address ORDER BY n DESC LIMIT 8""", [*args, *time_args])
    stats = collect_stats(owner, include_sim, range_key)
    unbound = db_count(
        f"SELECT COUNT(*) FROM sessions WHERE status='active' AND expires_at > ? AND is_test = 0 "
        f"AND device_id IS NULL {clause}", [ts(), *args])
    return render_template(
        "threats.html", signals=signals, sources=sources, status=stats["status"], cards=stats["cards"],
        settings=get_all_settings(), spec=SETTINGS_SPEC, ranges=RANGE_LABELS, range_key=range_key,
        include_sim=include_sim, unbound_sessions=unbound, admin=is_admin(),
        chart={"labels": [s["name"] for s in signals], "counts": [s["count"] for s in signals]})


@bp.post("/api/threats/scan")
@admin_required
def scan():
    """Housekeeping + posture scan. Everything reported here is read from the database."""
    expired = session_manager.expire_stale_sessions()
    purged_nonces = replay_protection.purge_expired_nonces()
    db = get_db()
    cur = db.execute("DELETE FROM verification_challenges WHERE expires_at < ?", (ts(),))
    db.commit()
    purged_challenges = cur.rowcount
    now = ts()
    unbound = db_count("SELECT COUNT(*) FROM sessions WHERE status='active' AND expires_at > ? AND is_test = 0 "
                       "AND device_id IS NULL", [now])
    active = db_count("SELECT COUNT(*) FROM sessions WHERE status='active' AND expires_at > ? AND is_test = 0", [now])
    open_inc = db_count("SELECT COUNT(*) FROM incidents WHERE status = 'open'")
    untrusted = db_count("SELECT COUNT(*) FROM devices WHERE is_test = 0 AND trust_status != 'trusted'")
    findings = []
    if unbound:
        findings.append(f"{unbound} of {active} active session(s) have no verified device binding.")
    if open_inc:
        findings.append(f"{open_inc} incident(s) are still open.")
    if untrusted:
        findings.append(f"{untrusted} registered device(s) are not in the trusted state.")
    if not findings:
        findings.append("No posture issues found.")
    detection_engine.record_security_event(
        "SCAN_COMPLETED", user_id=g.user["id"],
        detail=f"expired {expired} session(s), purged {purged_nonces} nonce(s) and {purged_challenges} challenge(s)",
        check_burst=False)
    return jsonify(ok=True, expired_sessions=expired, purged_nonces=purged_nonces,
                   purged_challenges=purged_challenges, active_sessions=active, unbound_sessions=unbound,
                   open_incidents=open_inc, findings=findings, scanned_at=now)
