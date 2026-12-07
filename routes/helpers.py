"""Decorators and small helpers shared by all blueprints."""
from __future__ import annotations

from functools import wraps
from math import ceil

from flask import g, jsonify, redirect, request, url_for, flash

from database import db_all, db_count
from security.detection_engine import REASONS


def wants_json() -> bool:
    return request.path.startswith("/api/")


def api_error(code: str, message: str, status: int = 400, **extra):
    return jsonify({"ok": False, "code": code, "message": message, **extra}), status


def json_body() -> dict:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def login_required(view):
    """Reject anonymous or invalid sessions (JSON 401 for the API, redirect for pages)."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("user") is None:
            failure = g.get("auth_failure")
            if wants_json():
                code = failure.code if failure else "AUTH_REQUIRED"
                spec = REASONS.get(code)
                return api_error(code, spec["message"] if spec else "Authentication required.", 401)
            if failure is not None:
                flash("Your session is no longer valid. Please sign in again.", "warning")
            target = request.path if request.method == "GET" else None
            return redirect(url_for("auth.login", next=target) if target and target != "/" else url_for("auth.login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if g.user["role"] != "admin":
            if wants_json():
                return api_error("FORBIDDEN", "Administrator permission required.", 403)
            flash("Administrator permission required.", "danger")
            return redirect(url_for("dashboard.index"))
        return view(*args, **kwargs)
    return wrapped


def is_admin() -> bool:
    return g.get("user") is not None and g.user["role"] == "admin"


def scope_user_id():
    """None for administrators (see everything), otherwise the current user's id."""
    return None if is_admin() else g.user["id"]


def paginate(count_sql: str, rows_sql: str, args: list, page: int, per_page: int = 20):
    total = db_count(count_sql, args)
    pages = max(1, ceil(total / per_page))
    page = min(max(page, 1), pages)
    rows = db_all(f"{rows_sql} LIMIT ? OFFSET ?", [*args, per_page, (page - 1) * per_page])
    return rows, {"page": page, "pages": pages, "total": total, "per_page": per_page}


def like(value: str) -> str:
    """Escape LIKE wildcards in user input (queries use ESCAPE '\\')."""
    return "%" + value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
