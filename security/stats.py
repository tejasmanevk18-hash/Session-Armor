"""
Statistics used by the dashboard, threat center and PDF report.
Every number is computed from the database at request time; nothing is hardcoded.
"""
from __future__ import annotations

from datetime import timedelta

from flask import current_app

from database import db_all, db_count, db_one
from security.detection_engine import REASONS, event_label
from security.security_utils import mask_session_id, parse_ts, ts, utcnow

RANGES = {"24h": 24, "7d": 24 * 7, "30d": 24 * 30, "all": None}
RANGE_LABELS = {"24h": "Last 24 hours", "7d": "Last 7 days", "30d": "Last 30 days", "all": "All time"}


def normalize_range(value: str | None) -> str:
    return value if value in RANGES else "7d"


def _since(range_key: str) -> str | None:
    hours = RANGES[range_key]
    return ts(utcnow() - timedelta(hours=hours)) if hours else None


def _filters(table_alias: str, user_id, include_sim, since=None, user_col="user_id", time_col="created_at",
             sim_col="is_simulated"):
    """Build a reusable WHERE fragment (always starts with 1=1) and its arguments."""
    p = f"{table_alias}." if table_alias else ""
    clause, args = " 1=1", []
    if user_id is not None:
        clause += f" AND {p}{user_col} = ?"
        args.append(user_id)
    if not include_sim and sim_col:
        clause += f" AND {p}{sim_col} = 0"
    if since:
        clause += f" AND {p}{time_col} >= ?"
        args.append(since)
    return clause, args


def _rows(sql, args=()):
    return [dict(r) for r in db_all(sql, args)]


def collect_stats(user_id: int | None = None, include_sim: bool = True, range_key: str = "7d") -> dict:
    range_key = normalize_range(range_key)
    since = _since(range_key)
    now = ts()

    ev_where, ev_args = _filters("", user_id, include_sim, since)
    inc_where, inc_args = _filters("", user_id, include_sim)

    sess_clause, sess_args = ("AND user_id = ?", [user_id]) if user_id is not None else ("", [])
    cards = {
        "active_sessions": db_count(
            f"SELECT COUNT(*) FROM sessions WHERE status='active' AND expires_at > ? AND is_test = 0 {sess_clause}",
            [now, *sess_args]),
        "registered_devices": db_count(
            f"SELECT COUNT(*) FROM devices WHERE is_test = 0 {sess_clause}", sess_args),
        "trusted_devices": db_count(
            f"SELECT COUNT(*) FROM devices WHERE is_test = 0 AND trust_status='trusted' {sess_clause}", sess_args),
        "suspicious_activities": db_count(
            f"SELECT COUNT(*) FROM security_events WHERE {ev_where} AND severity IN ('medium','high','critical')", ev_args),
        "blocked_attempts": db_count(
            f"SELECT COUNT(*) FROM security_events WHERE {ev_where} AND outcome='blocked'", ev_args),
        "total_events": db_count(f"SELECT COUNT(*) FROM security_events WHERE {ev_where}", ev_args),
        "open_incidents": db_count(f"SELECT COUNT(*) FROM incidents WHERE {inc_where} AND status='open'", inc_args),
        "total_incidents": db_count(f"SELECT COUNT(*) FROM incidents WHERE {inc_where}", inc_args),
    }

    high_open = db_count(
        f"SELECT COUNT(*) FROM incidents WHERE {inc_where} AND status='open' AND severity IN ('high','critical')", inc_args)
    if high_open:
        status = {"level": "at_risk", "label": "At Risk",
                  "text": f"{high_open} high-severity incident(s) need review."}
    elif cards["open_incidents"]:
        status = {"level": "elevated", "label": "Elevated",
                  "text": f"{cards['open_incidents']} open incident(s) awaiting review."}
    else:
        status = {"level": "secure", "label": "Secure", "text": "No open incidents. All checks are passing."}

    return {
        "range": range_key,
        "range_label": RANGE_LABELS[range_key],
        "cards": cards,
        "status": status,
        "activity": _activity(user_id, include_sim, range_key),
        "attack_breakdown": _attack_breakdown(ev_where, ev_args),
        "severity_breakdown": _severity_breakdown(ev_where, ev_args),
        "recent_events": _recent_events(user_id, include_sim, since),
        "latest_incidents": _latest_incidents(*_filters("i", user_id, include_sim)),
        "active_sessions": _active_sessions(user_id),
        "devices": _devices(user_id),
        "device_summary": _device_summary(user_id),
        "generated_at": now,
    }


# ------------------------------------------------------------------------- pieces
def _activity(user_id, include_sim, range_key) -> dict:
    """Event counts per bucket (hourly for 24h, daily otherwise), in the display time zone."""
    offset = timedelta(minutes=current_app.config["DISPLAY_UTC_OFFSET_MINUTES"])
    hourly = range_key == "24h"
    buckets = 24 if hourly else (7 if range_key == "7d" else 30)
    now_local = utcnow() + offset
    if hourly:
        end = now_local.replace(minute=0, second=0, microsecond=0)
        starts = [end - timedelta(hours=buckets - 1 - i) for i in range(buckets)]
        key = lambda d: d.strftime("%Y-%m-%d %H")
        label = lambda d: d.strftime("%H:00")
    else:
        end = now_local.replace(hour=0, minute=0, second=0, microsecond=0)
        starts = [end - timedelta(days=buckets - 1 - i) for i in range(buckets)]
        key = lambda d: d.strftime("%Y-%m-%d")
        label = lambda d: d.strftime("%d %b")
    index = {key(s): i for i, s in enumerate(starts)}
    total, blocked, suspicious = [0] * buckets, [0] * buckets, [0] * buckets

    where, args = _filters("", user_id, include_sim, ts(starts[0] - offset))
    for row in db_all(f"SELECT created_at, outcome, severity FROM security_events WHERE {where}", args):
        local = parse_ts(row["created_at"]) + offset
        i = index.get(key(local))
        if i is None:
            continue
        total[i] += 1
        if row["outcome"] == "blocked":
            blocked[i] += 1
        if row["severity"] in ("medium", "high", "critical"):
            suspicious[i] += 1
    return {"labels": [label(s) for s in starts], "total": total, "blocked": blocked, "suspicious": suspicious}


def _attack_breakdown(where, args) -> list[dict]:
    rows = db_all(
        f"""SELECT event_type, COUNT(*) AS n FROM security_events
            WHERE {where} AND outcome = 'blocked' GROUP BY event_type ORDER BY n DESC LIMIT 8""", args)
    return [{"code": r["event_type"], "label": event_label(r["event_type"]), "count": r["n"]} for r in rows]


def _severity_breakdown(where, args) -> dict:
    out = {"info": 0, "low": 0, "medium": 0, "high": 0, "critical": 0}
    for r in db_all(f"SELECT severity, COUNT(*) AS n FROM security_events WHERE {where} GROUP BY severity", args):
        out[r["severity"]] = r["n"]
    return out


def _browser_label(user_agent: str | None) -> str:
    """Return a short browser name without exposing the full User-Agent string."""
    ua = user_agent or ""
    if "Edg/" in ua:
        return "Edge"
    if "OPR/" in ua:
        return "Opera"
    if "Firefox/" in ua:
        return "Firefox"
    if "Chrome/" in ua or "CriOS/" in ua:
        return "Chrome"
    if "Safari/" in ua:
        return "Safari"
    return "Unknown browser"


def _recent_events(user_id, include_sim, since, limit=8) -> list[dict]:
    where, args = _filters("e", user_id, include_sim, since)
    rows = _rows(
        f"""SELECT e.id, e.event_type, e.title, e.severity, e.outcome, e.ip_address, e.detail,
                   e.is_simulated, e.created_at, e.user_id, e.session_id, e.user_agent,
                   d.name AS device_name, d.browser AS device_browser
            FROM security_events e
            LEFT JOIN sessions s ON s.id = e.session_id
            LEFT JOIN devices d ON d.id = COALESCE(e.device_id, s.device_id)
            WHERE {where} ORDER BY e.id DESC LIMIT ?""", [*args, limit])
    incident_where, incident_args = _filters("i", user_id, include_sim)
    incidents = _rows(
        f"""SELECT incident_type, status, user_id, session_id, is_simulated
            FROM incidents i WHERE {incident_where}""", incident_args)
    labels = {
        "detected": "Detected",
        "under_investigation": "Under investigation",
        "resolved": "Resolved",
    }
    for row in rows:
        row["browser"] = row.pop("device_browser") or _browser_label(row.pop("user_agent"))
        row["device"] = row.pop("device_name") or (
            "Unbound browser" if row["session_id"] is not None else "Unknown device"
        )
        incident_type = REASONS.get(row["event_type"], {}).get("incident")
        matches = [
            incident for incident in incidents
            if incident_type
            and incident["incident_type"] == incident_type
            and incident["user_id"] == row["user_id"]
            and incident["session_id"] == row["session_id"]
            and incident["is_simulated"] == row["is_simulated"]
        ]
        if any(incident["status"] == "open" for incident in matches):
            row["status"] = "under_investigation"
        elif matches:
            row["status"] = "resolved"
        else:
            row["status"] = "detected"
        row["status_label"] = labels[row["status"]]
        for key in ("user_id", "session_id", "user_agent"):
            row.pop(key, None)
    return rows


def _latest_incidents(where, args, limit=6) -> list[dict]:
    rows = _rows(
        f"""SELECT i.id, i.incident_type, i.severity, i.status, i.occurrences, i.is_simulated, i.created_at,
                   s.public_id AS session_public_id
            FROM incidents i LEFT JOIN sessions s ON s.id = i.session_id
            WHERE {where}
            ORDER BY i.id DESC LIMIT ?""", [*args, limit])
    for r in rows:
        r["session_masked"] = mask_session_id(r.pop("session_public_id"))
    return rows


def _active_sessions(user_id, limit=6) -> list[dict]:
    clause, args = ("AND s.user_id = ?", [user_id]) if user_id is not None else ("", [])
    rows = _rows(
        f"""SELECT s.id, s.public_id, s.created_at, s.last_activity, s.expires_at, u.username, d.name AS device_name
            FROM sessions s JOIN users u ON u.id = s.user_id LEFT JOIN devices d ON d.id = s.device_id
            WHERE s.status='active' AND s.expires_at > ? AND s.is_test = 0 {clause}
            ORDER BY s.last_activity DESC LIMIT ?""", [ts(), *args, limit])
    for r in rows:
        r["masked"] = mask_session_id(r.pop("public_id"))
    return rows


def _devices(user_id, limit=6) -> list[dict]:
    clause, args = ("AND d.user_id = ?", [user_id]) if user_id is not None else ("", [])
    return _rows(
        f"""SELECT d.id, d.device_uid, d.name, d.browser, d.verification_status, d.trust_status,
                   d.last_active_at, u.username
            FROM devices d JOIN users u ON u.id = d.user_id
            WHERE d.is_test = 0 {clause} ORDER BY COALESCE(d.last_active_at, d.registered_at) DESC LIMIT ?""",
        [*args, limit])


def _device_summary(user_id) -> dict:
    clause, args = ("AND user_id = ?", [user_id]) if user_id is not None else ("", [])
    out = {"trusted": 0, "untrusted": 0, "revoked": 0}
    for r in db_all(f"SELECT trust_status, COUNT(*) AS n FROM devices WHERE is_test = 0 {clause} GROUP BY trust_status", args):
        out[r["trust_status"]] = r["n"]
    return out


def latest_simulations(user_id: int | None, limit_per_key: int = 1) -> list[dict]:
    """Most recent result for each simulation (used by the report and the lab page)."""
    clause, args = ("WHERE user_id = ?", [user_id]) if user_id is not None else ("", [])
    rows = _rows(f"SELECT * FROM simulation_results {clause} ORDER BY id DESC", args)
    seen: dict[str, int] = {}
    out = []
    for r in rows:
        seen[r["sim_key"]] = seen.get(r["sim_key"], 0) + 1
        if seen[r["sim_key"]] <= limit_per_key:
            out.append(r)
    return out


def threat_rule_stats(user_id: int | None, include_sim: bool = True, hours: int | None = None) -> dict:
    """Per-reason counters for the Threat Detection Center."""
    since = ts(utcnow() - timedelta(hours=hours)) if hours else None
    where, args = _filters("", user_id, include_sim, since)
    counts = {r["event_type"]: r["n"] for r in db_all(
        f"SELECT event_type, COUNT(*) AS n FROM security_events WHERE {where} GROUP BY event_type", args)}
    last_seen = {r["event_type"]: r["t"] for r in db_all(
        f"SELECT event_type, MAX(created_at) AS t FROM security_events WHERE {where} GROUP BY event_type", args)}
    return {"counts": counts, "last_seen": last_seen}
