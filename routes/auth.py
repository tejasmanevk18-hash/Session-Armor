"""Registration, login and logout."""
import ipaddress
import re
import secrets
from datetime import timedelta
from urllib.parse import urlsplit

from flask import (Blueprint, current_app, flash, g, redirect, render_template, request, session as flask_session,
                   url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from database import db_count, db_exec, db_one, get_db, for_update
from routes.helpers import login_required
from security import detection_engine, email_service, session_manager
from security.security_utils import (EMAIL_RE, USERNAME_RE, clean_text, keyed_hash, parse_ts, password_errors,
                                     safe_equals, ts, utcnow)

bp = Blueprint("auth", __name__)

# Verified when the account does not exist so response time does not reveal valid usernames.
_DUMMY_HASH = generate_password_hash("session-armor-timing-equaliser")
RESET_OTP_TTL_MINUTES = 5
RESET_GRANT_TTL_MINUTES = 10
RESET_OTP_MAX_ATTEMPTS = 5
RESET_EMAIL_LIMIT = 3
RESET_IP_LIMIT = 10
RESET_RATE_WINDOW_MINUTES = 15
RESET_RESEND_COOLDOWN_SECONDS = 60
RESET_GENERIC_MESSAGE = (
    "If the address belongs to an active account and email delivery is available, a reset code may arrive. "
    "This page does not confirm delivery. Check your inbox or try again later."
)
RESET_INVALID_MESSAGE = "The code or reset session is invalid or expired. Request a new code and try again."


def _public_https_base_url() -> str | None:
    base_url = current_app.config.get("SA_PUBLIC_URL", "").strip().rstrip("/")
    try:
        parsed = urlsplit(base_url)
        hostname = (parsed.hostname or "").lower().rstrip(".")
    except ValueError:
        return None
    if (parsed.scheme.lower() != "https" or not hostname or parsed.username or parsed.password or
            parsed.query or parsed.fragment):
        return None
    try:
        if not ipaddress.ip_address(hostname).is_global:
            return None
    except ValueError:
        if ("." not in hostname or hostname.endswith((".localhost", ".local", ".test", ".example", ".invalid"))):
            return None
    return base_url


def _safe_next(target: str | None) -> str | None:
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return None


def _log_login(user, username: str, success: bool, reason: str) -> None:
    db_exec(
        "INSERT INTO login_activity (user_id, username, success, reason, ip_address, user_agent, created_at) "
        "VALUES (?,?,?,?,?,?,?)",
        (user["id"] if user else None, username[:80], 1 if success else 0, reason, request.remote_addr,
         (request.headers.get("User-Agent") or "")[:255], ts()))


def _derive_username(email: str) -> str:
    """Unique, valid username from the part of the email before the @ (alice@x.com -> alice, alice2, ...)."""
    base = re.sub(r"[^A-Za-z0-9_.-]", "", email.split("@")[0])[:26] or "user"
    if len(base) < 3:
        base += "user"
    candidate, n = base, 1
    while db_one("SELECT 1 FROM users WHERE LOWER(username) = LOWER(?)", (candidate,)):
        n += 1
        candidate = f"{base}{n}"
    return candidate[:32]


def _reset_hash(purpose: str, value: str) -> str:
    return keyed_hash(current_app.config["SECRET_KEY"], f"password-reset:{purpose}:{value}")


def _start_password_reset(email: str):
    """Create an opaque, rate-limited reset request; unknown addresses get no OTP."""
    db = get_db()
    now = utcnow()
    now_text = ts(now)
    window_start = ts(now - timedelta(minutes=RESET_RATE_WINDOW_MINUTES))
    email_hash = _reset_hash("email", email)
    ip_hash = _reset_hash("ip", request.remote_addr or "unknown")
    db.execute("BEGIN IMMEDIATE")
    try:
        db.execute("DELETE FROM password_reset_requests WHERE created_at < ?",
                   (ts(now - timedelta(days=1)),))
        email_count = db.execute(
            "SELECT COUNT(*) FROM password_reset_requests WHERE email_hash = ? AND created_at >= ?",
            (email_hash, window_start),
        ).fetchone()[0]
        ip_count = db.execute(
            "SELECT COUNT(*) FROM password_reset_requests WHERE ip_hash = ? AND created_at >= ?",
            (ip_hash, window_start),
        ).fetchone()[0]
        recent = db.execute(
            "SELECT 1 FROM password_reset_requests WHERE email_hash = ? AND created_at >= ? LIMIT 1",
            (email_hash, ts(now - timedelta(seconds=RESET_RESEND_COOLDOWN_SECONDS))),
        ).fetchone()
        if email_count >= RESET_EMAIL_LIMIT or ip_count >= RESET_IP_LIMIT or recent:
            db.commit()
            return None, None, None

        user = db.execute(
            "SELECT id, email FROM users WHERE LOWER(email) = LOWER(?) AND is_active = 1",
            (email,),
        ).fetchone()
        request_id = secrets.token_urlsafe(32)
        otp = f"{secrets.randbelow(1_000_000):06d}" if user else None
        otp_hash = _reset_hash("otp", f"{request_id}:{otp}") if otp else None
        db.execute(
            """INSERT INTO password_reset_requests
               (request_hash, user_id, email_hash, ip_hash, otp_hash, created_at, expires_at)
               VALUES (?,?,?,?,?,?,?)""",
            (_reset_hash("request", request_id), user["id"] if user else None, email_hash, ip_hash, otp_hash,
             now_text, ts(now + timedelta(minutes=RESET_OTP_TTL_MINUTES))),
        )
        db.commit()
    except Exception:
        db.rollback()
        raise
    return request_id, otp, user["email"] if user and otp else None


def _consume_reset_otp(request_id: str, submitted_otp: str):
    """Consume a matching OTP once and issue a separate short-lived reset grant."""
    db = get_db()
    now = ts()
    request_hash = _reset_hash("request", request_id)
    db.execute("BEGIN IMMEDIATE")
    try:
        row = db.execute(for_update("SELECT * FROM password_reset_requests WHERE request_hash = ?"),
                         (request_hash,)).fetchone()
        if (row is None or row["user_id"] is None or not row["otp_hash"] or row["used_at"] or
                row["verified_at"] or row["attempts"] >= RESET_OTP_MAX_ATTEMPTS or row["expires_at"] <= now):
            if row and row["expires_at"] <= now and not row["used_at"]:
                db.execute("UPDATE password_reset_requests SET otp_hash=NULL, used_at=? WHERE id=?",
                           (now, row["id"]))
            db.commit()
            return None

        expected = _reset_hash("otp", f"{request_id}:{submitted_otp}")
        if not re.fullmatch(r"\d{6}", submitted_otp or "") or not safe_equals(row["otp_hash"], expected):
            attempts = row["attempts"] + 1
            db.execute(
                """UPDATE password_reset_requests SET attempts=?, otp_hash=?, used_at=?
                   WHERE id=? AND used_at IS NULL AND verified_at IS NULL""",
                (attempts, None if attempts >= RESET_OTP_MAX_ATTEMPTS else row["otp_hash"],
                 now if attempts >= RESET_OTP_MAX_ATTEMPTS else None, row["id"]),
            )
            db.commit()
            return None

        grant = secrets.token_urlsafe(32)
        db.execute(
            """UPDATE password_reset_requests SET otp_hash=NULL, verified_at=?, reset_grant_hash=?,
               grant_expires_at=? WHERE id=? AND used_at IS NULL AND verified_at IS NULL""",
            (now, _reset_hash("grant", f"{request_id}:{grant}"),
             ts(utcnow() + timedelta(minutes=RESET_GRANT_TTL_MINUTES)), row["id"]),
        )
        db.commit()
        return grant
    except Exception:
        db.rollback()
        raise


def _reset_password(request_id: str, grant: str, password: str, confirmation: str):
    request_hash = _reset_hash("request", request_id)
    grant_hash = _reset_hash("grant", f"{request_id}:{grant}")
    row = db_one("SELECT * FROM password_reset_requests WHERE request_hash = ?", (request_hash,))
    if (row is None or row["user_id"] is None or not row["verified_at"] or not row["reset_grant_hash"] or
        row["used_at"] or not row["grant_expires_at"] or row["grant_expires_at"] <= ts() or
            not safe_equals(row["reset_grant_hash"], grant_hash)):
        return None, RESET_INVALID_MESSAGE

    user = db_one("SELECT * FROM users WHERE id = ? AND is_active = 1", (row["user_id"],))
    if user is None:
        return None, RESET_INVALID_MESSAGE
    errors = password_errors(password, user["username"], current_app.config["PASSWORD_MIN_LENGTH"])
    if password != confirmation:
        errors.append("Passwords do not match.")
    if check_password_hash(user["password_hash"], password):
        errors.append("Choose a password different from your current password.")
    if errors:
        return errors, None

    password_hash = generate_password_hash(password)
    db = get_db()
    now = ts()
    db.execute("BEGIN IMMEDIATE")
    try:
        current = db.execute(for_update("SELECT * FROM password_reset_requests WHERE request_hash = ?"),
                             (request_hash,)).fetchone()
        if (current is None or current["user_id"] != user["id"] or not current["verified_at"] or current["used_at"] or
                not current["grant_expires_at"] or current["grant_expires_at"] <= now or
                not safe_equals(current["reset_grant_hash"], grant_hash)):
            db.rollback()
            return None, RESET_INVALID_MESSAGE
        db.execute("UPDATE users SET password_hash=?, failed_logins=0, locked_until=NULL WHERE id=?",
                   (password_hash, user["id"]))
        db.execute(
            """UPDATE password_reset_requests SET used_at=?, otp_hash=NULL, reset_grant_hash=NULL
               WHERE user_id=? AND used_at IS NULL""",
            (now, user["id"]),
        )
        db.commit()
    except Exception:
        db.rollback()
        raise

    session_manager.revoke_all_for_user(user["id"], reason="password reset")
    detection_engine.record_security_event("PASSWORD_CHANGED", user_id=user["id"],
                                           detail="Password reset completed", check_burst=False)
    return [], None


@bp.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if g.user is not None:
        return redirect(url_for("dashboard.index"))

    if request.method == "GET":
        stage = "request"
        return render_template("forgot.html", stage=stage, request_id="", grant="", message=None,
                               error=None, errors=[])

    action = request.form.get("action", "request")
    if action == "request":
        email = clean_text(request.form.get("email"), 254).lower()
        if not EMAIL_RE.match(email):
            return render_template("forgot.html", stage="request", request_id="", grant="", message=None,
                                   error="Enter a valid email address.", errors=[]), 400
        request_id, otp, recipient = _start_password_reset(email)
        if otp and recipient:
            if email_service.send_password_reset_otp(recipient, otp):
                pass
            else:
                db_exec(
                    """UPDATE password_reset_requests SET otp_hash=NULL, used_at=?
                       WHERE request_hash=? AND used_at IS NULL""",
                    (ts(), _reset_hash("request", request_id)),
                )
                request_id = ""
        else:
            request_id = ""
        return render_template(
            "forgot.html",
            stage="otp" if request_id else "request",
            request_id=request_id or "",
            grant="",
            message=RESET_GENERIC_MESSAGE,
            error=None,
            errors=[],
        ), 200

    request_id = request.form.get("request_id", "")
    if len(request_id) > 100:
        request_id = ""
    if action == "verify":
        grant = _consume_reset_otp(request_id, request.form.get("otp", "").strip())
        if grant is None:
            return render_template("forgot.html", stage="otp", request_id=request_id, grant="", message=None,
                                   error=RESET_INVALID_MESSAGE, errors=[]), 400
        return render_template("forgot.html", stage="reset", request_id=request_id, grant=grant,
                               message="Code verified. Choose a new password.", error=None, errors=[]), 200

    if action == "reset":
        errors, error = _reset_password(request_id, request.form.get("grant", ""),
                                        request.form.get("new_password", ""),
                                        request.form.get("confirm_password", ""))
        if error:
            return render_template("forgot.html", stage="reset", request_id=request_id,
                                   grant=request.form.get("grant", ""), message=None,
                                   error=error, errors=[]), 400
        if errors:
            return render_template("forgot.html", stage="reset", request_id=request_id,
                                   grant=request.form.get("grant", ""), message=None,
                                   error=None, errors=errors), 400
        flash("Your password has been updated. Sign in with your new password.", "success")
        return redirect(url_for("auth.login"))

    return render_template("forgot.html", stage="request", request_id="", grant="", message=None,
                           error="Invalid password reset request.", errors=[]), 400


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user is not None:
        return redirect(url_for("dashboard.index"))
    next_url = _safe_next(request.values.get("next"))
    if request.method == "GET":
        return render_template("login.html", next_url=next_url, username="")

    identifier = clean_text(request.form.get("username"), 254)
    password = request.form.get("password", "")
    generic = "Invalid username or password, or the account is temporarily locked."

    def deny(status=401):
        return render_template("login.html", error=generic, next_url=next_url, username=identifier), status

    if not identifier or not password or len(password) > 256:
        return deny(400)

    user = db_one(
        "SELECT * FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?)",
        (identifier, identifier),
    )
    now = utcnow()
    if user and user["locked_until"] and parse_ts(user["locked_until"]) > now:
        _log_login(user, identifier, False, "account locked")
        check_password_hash(_DUMMY_HASH, password)
        return deny()

    valid = check_password_hash(user["password_hash"] if user else _DUMMY_HASH, password)
    if not user or not valid or not user["is_active"]:
        _log_login(user, identifier, False, "bad credentials" if user else "unknown user")
        if user:
            db = get_db()
            db.execute(
                "UPDATE users SET failed_logins = failed_logins + 1 WHERE id = ?",
                (user["id"],),
            )
            db.commit()
            counter = db.execute(
                "SELECT failed_logins FROM users WHERE id = ?",
                (user["id"],),
            ).fetchone()
            failures = int(counter[0]) if counter else user["failed_logins"] + 1
            if failures >= current_app.config["MAX_FAILED_LOGINS"]:
                db_exec("UPDATE users SET failed_logins = 0, locked_until = ? WHERE id = ?",
                        (ts(now + timedelta(minutes=current_app.config["LOCKOUT_MINUTES"])), user["id"]))
                detection_engine.record_security_event(
                    "ACCOUNT_LOCKED", user_id=user["id"],
                    detail=f"{failures} failed sign-ins; locked for {current_app.config['LOCKOUT_MINUTES']} min")
            else:
                db_exec("UPDATE users SET failed_logins = ? WHERE id = ?", (failures, user["id"]))
                detection_engine.record_security_event("LOGIN_FAILED", user_id=user["id"],
                                                       detail=f"Failed sign-in {failures}", check_burst=False)
        return deny()

    ua = (request.headers.get("User-Agent") or "")[:255]
    new_browser_context = bool(ua and not db_one(
        "SELECT 1 FROM login_activity WHERE user_id = ? AND success = 1 AND user_agent = ? LIMIT 1",
        (user["id"], ua)))

    # ---- success: rotate the session identifier (fixation defence) ----------
    if g.session is not None:
        session_manager.revoke_session(g.session["id"], reason="rotated at login", record=False)
    flask_session.clear()
    row, token = session_manager.create_session(user["id"], ip=request.remote_addr,
                                                user_agent=request.headers.get("User-Agent"))
    db_exec("UPDATE users SET failed_logins = 0, locked_until = NULL, last_login_at = ? WHERE id = ?",
            (ts(), user["id"]))
    _log_login(user, identifier, True, "signed in")
    detection_engine.record_security_event("LOGIN_SUCCESS", user_id=user["id"], session_id=row["id"],
                                           detail="New session issued", check_burst=False)
    if new_browser_context:
        detection_engine.record_security_event(
            "NEW_DEVICE_LOGIN", user_id=user["id"], session_id=row["id"],
            detail="Successful login from a browser context not previously seen", check_burst=False)
    response = redirect(next_url or url_for("dashboard.index"))
    session_manager.set_session_cookie(response, token, row["expires_at"],
                                       persistent=request.form.get("remember") == "1")
    g.clear_cookie = False  # do not let the stale-cookie cleanup delete the new cookie
    return response


@bp.route("/register", methods=["GET", "POST"])
def register():
    if g.user is not None:
        return redirect(url_for("dashboard.index"))
    if request.method == "GET":
        return render_template("register.html", values={}, errors={})

    values = {
        "username": clean_text(request.form.get("username"), 40),
        "email": clean_text(request.form.get("email"), 254).lower(),
        "display_name": clean_text(request.form.get("display_name"), 60),
    }
    password = request.form.get("password", "")
    confirm = request.form.get("confirm_password", "")
    errors: dict[str, list[str]] = {}

    def add(field, message):
        errors.setdefault(field, []).append(message)

    if len(values["display_name"]) < 2:
        add("display_name", "Enter your full name.")
    if not EMAIL_RE.match(values["email"]):
        add("email", "Enter a valid email address.")
    elif not values["username"]:
        # The sign-up form asks for name + email only; the sign-in handle is derived from the email.
        values["username"] = _derive_username(values["email"])
    if values["username"] and not USERNAME_RE.match(values["username"]):
        add("username", "Username must be 3-32 characters: letters, numbers, dot, dash or underscore.")
    for message in password_errors(password, values["username"], current_app.config["PASSWORD_MIN_LENGTH"]):
        add("password", message)
    if password != confirm:
        add("confirm_password", "Passwords do not match.")
    if "username" not in errors and db_one(
            "SELECT 1 FROM users WHERE LOWER(username) = LOWER(?)", (values["username"],)):
        add("username", "That username is already taken.")
    if "email" not in errors and db_one(
            "SELECT 1 FROM users WHERE LOWER(email) = LOWER(?)", (values["email"],)):
        add("email", "An account with that email already exists.")

    if errors:
        return render_template("register.html", values=values, errors=errors), 400

    role = "admin" if db_count("SELECT COUNT(*) FROM users") == 0 else "user"  # first account administers the system
    user_id = db_exec(
        "INSERT INTO users (username, email, display_name, password_hash, role, created_at) VALUES (?,?,?,?,?,?)",
        (values["username"], values["email"], values["display_name"] or values["username"],
         generate_password_hash(password), role, ts()))
    detection_engine.record_security_event("USER_REGISTERED", user_id=user_id,
                                           detail=f"Role: {role}", check_burst=False)
    if not current_app.testing:
        public_base_url = _public_https_base_url()
        if public_base_url is None:
            current_app.logger.error(
                "Welcome email not sent: configure SA_PUBLIC_URL as the public HTTPS application URL.")
        else:
            try:
                welcome_sent = email_service.send_welcome_email(
                    values["email"],
                    values["display_name"],
                    public_base_url + url_for("dashboard.index"),
                    public_base_url + url_for("static", filename="images/logo.svg"),
                )
                if not welcome_sent:
                    current_app.logger.error("Welcome email was not accepted by Brevo.")
            except Exception as error:
                current_app.logger.error("Welcome email attempt failed (%s); registration remains successful.",
                                         type(error).__name__)
    flash("Account created. Sign in to open your console." + (" You are the administrator." if role == "admin" else ""),
          "success")
    return redirect(url_for("auth.login"))


@bp.post("/logout")
@login_required
def logout():
    # Retire this browser's push association; the service-worker subscription can be re-associated at next login.
    db_exec("DELETE FROM fcm_installations WHERE session_id = ?", (g.session["id"],))
    session_manager.revoke_session(g.session["id"], by_user_id=g.user["id"], reason="logout", record=False)
    detection_engine.record_security_event("LOGOUT", user_id=g.user["id"], session_id=g.session["id"],
                                           detail="User signed out", check_burst=False)
    response = redirect(url_for("auth.login"))
    session_manager.clear_session_cookie(response)
    g.clear_cookie = False
    flash("You have been signed out.", "info")
    return response
