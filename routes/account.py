"""Settings and user profile."""
from flask import Blueprint, current_app, flash, g, redirect, render_template, request, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from config import SETTINGS_SPEC
from database import db_all, db_count, db_exec, db_one, get_all_settings, settings_key_column
from routes.helpers import is_admin, login_required
from security import detection_engine, session_manager
from security.security_utils import EMAIL_RE, clean_text, password_errors, ts

bp = Blueprint("account", __name__)


@bp.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    current = get_all_settings()
    errors: dict[str, str] = {}
    if request.method == "POST":
        if not is_admin():
            flash("Only an administrator can change security settings.", "danger")
            return redirect(url_for("account.settings"))
        new_values: dict[str, int] = {}
        for key, spec in SETTINGS_SPEC.items():
            if spec.get("boolean"):
                new_values[key] = 1 if request.form.get(key) == "1" else 0
                continue
            raw = (request.form.get(key) or "").strip()
            try:
                number = int(raw)
            except ValueError:
                errors[key] = "Enter a whole number."
                continue
            if not spec["min"] <= number <= spec["max"]:
                errors[key] = f"Must be between {spec['min']} and {spec['max']}."
                continue
            new_values[key] = number
        if not errors:
            changed = []
            for key, value in new_values.items():
                if value != current[key]:
                    changed.append(f"{key}: {current[key]} -> {value}")
                    settings_update = (
                        f"UPDATE settings SET value = ?, updated_at = ?, updated_by = ? "
                        f"WHERE {settings_key_column()} = ?"
                    )
                    db_exec(settings_update, (str(value), ts(), g.user["id"], key))
            if changed:
                detection_engine.record_security_event("SETTINGS_CHANGED", user_id=g.user["id"],
                                                       session_id=g.session["id"], detail="; ".join(changed),
                                                       check_burst=False)
                flash("Security settings saved.", "success")
            else:
                flash("No changes to save.", "info")
            return redirect(url_for("account.settings"))
        current = {**current, **{k: request.form.get(k, current[k]) for k in SETTINGS_SPEC if k in errors}}
    return render_template("settings.html", values=current, spec=SETTINGS_SPEC, errors=errors, admin=is_admin(),
                           cookie_cfg={"secure": current_app.config["COOKIE_SECURE"],
                                       "samesite": current_app.config["COOKIE_SAMESITE"],
                                       "env": current_app.config["ENVIRONMENT"]})


@bp.get("/profile")
@login_required
def profile():
    logins = db_all("SELECT * FROM login_activity WHERE user_id = ? ORDER BY id DESC LIMIT 8", (g.user["id"],))
    device = db_one("SELECT * FROM devices WHERE id = ?", (g.session["device_id"],)) if g.session["device_id"] else None
    counts = {
        "active_sessions": db_count("SELECT COUNT(*) FROM sessions WHERE user_id = ? AND status='active' AND expires_at > ? "
                                    "AND is_test = 0", (g.user["id"], ts())),
        "devices": db_count("SELECT COUNT(*) FROM devices WHERE user_id = ? AND is_test = 0", (g.user["id"],)),
        "incidents": db_count("SELECT COUNT(*) FROM incidents WHERE user_id = ?", (g.user["id"],)),
    }
    return render_template("profile.html", logins=logins, bound_device=device, counts=counts, errors={})


@bp.post("/profile")
@login_required
def update_profile():
    name = clean_text(request.form.get("display_name"), 60)
    email = clean_text(request.form.get("email"), 254).lower()
    if not name:
        flash("Display name cannot be empty.", "danger")
    elif not EMAIL_RE.match(email):
        flash("Enter a valid email address.", "danger")
    elif db_one("SELECT 1 FROM users WHERE LOWER(email) = LOWER(?) AND id != ?", (email, g.user["id"])):
        flash("That email is used by another account.", "danger")
    else:
        db_exec("UPDATE users SET display_name = ?, email = ? WHERE id = ?", (name, email, g.user["id"]))
        flash("Profile updated.", "success")
    return redirect(url_for("account.profile"))


@bp.post("/profile/password")
@login_required
def change_password():
    current_pw = request.form.get("current_password", "")
    new_pw = request.form.get("new_password", "")
    confirm = request.form.get("confirm_password", "")
    if not check_password_hash(g.user["password_hash"], current_pw):
        detection_engine.record_security_event("REAUTH_FAILED", user_id=g.user["id"], session_id=g.session["id"],
                                               detail="Password change refused: current password wrong")
        flash("Current password is incorrect.", "danger")
        return redirect(url_for("account.profile"))
    problems = password_errors(new_pw, g.user["username"], current_app.config["PASSWORD_MIN_LENGTH"])
    if new_pw != confirm:
        problems.append("New passwords do not match.")
    if check_password_hash(g.user["password_hash"], new_pw):
        problems.append("Choose a password different from the current one.")
    if problems:
        flash(" ".join(problems), "danger")
        return redirect(url_for("account.profile"))
    db_exec("UPDATE users SET password_hash = ? WHERE id = ?", (generate_password_hash(new_pw), g.user["id"]))
    revoked = session_manager.revoke_all_for_user(g.user["id"], except_session_id=g.session["id"],
                                                  by_user_id=g.user["id"], reason="password changed")
    detection_engine.record_security_event("PASSWORD_CHANGED", user_id=g.user["id"], session_id=g.session["id"],
                                           detail=f"{revoked} other session(s) revoked", check_burst=False)
    flash(f"Password changed. {revoked} other session(s) were signed out.", "success")
    return redirect(url_for("account.profile"))
