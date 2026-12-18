"""
Session Armor - Session Hijacking Defense System
Application factory and request pipeline.

Request pipeline (runs for every request):
  1. authenticate : validate the session cookie against the server-side record
  2. csrf_protect : require a valid CSRF token on state-changing requests
  3. view         : the route itself (login_required / admin_required decorators)
  4. after_request: security headers, cookie clean-up
"""
from flask import Flask, g, jsonify, render_template, request
from werkzeug.exceptions import HTTPException

import database
from config import Config
from security import detection_engine, notifications, session_manager
from security.security_utils import mask_session_id, to_local

OFFICIAL_PROJECT_NAME = "SessionArmor - Session Hijacking Defense System"
SHORT_PROJECT_NAME = "SessionArmor"

# Signed requests under /api/secure/ are protected by the device signature itself (which binds method, path,
# body, nonce and time), not by a CSRF token. /api/ext/ is the browser-extension API: it never uses cookies
# (bearer token only), so there is no ambient credential for a CSRF attack to ride on.
CSRF_EXEMPT_PREFIXES = ("/api/secure/", "/api/ext/", "/api/mobile/")

NAV = [
    ("dashboard.index", "Dashboard", "bi-grid-1x2"),
    ("protection.page", "Protection", "bi-shield-check"),
    ("events.logs", "Activity History", "bi-clock-history"),
    ("incidents.page", "Security Alerts", "bi-exclamation-shield"),
    ("events.threats", "Detection Analysis", "bi-activity"),
    ("account.profile", "Account Profile", "bi-person-circle"),
    ("reports.page", "Security Reports", "bi-file-earmark-text"),
    ("simulations.lab", "Attack Simulation Lab", "bi-bug"),
    ("account.settings", "Settings", "bi-sliders"),
]

CSP = ("default-src 'self'; script-src 'self' https://www.gstatic.com; "
       "style-src 'self' 'unsafe-inline'; "
       "font-src 'self' data:; img-src 'self' data:; "
       "connect-src 'self' https://*.googleapis.com https://*.firebaseio.com wss://*.firebaseio.com; "
       "worker-src 'self'; manifest-src 'self'; "
       "frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'")


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)
    if app.config.get("DATABASE_URL"):
        database.validate_database_url(app.config["DATABASE_URL"])
    database.init_app(app)

    # ------------------------------------------------------------ request pipeline
    @app.before_request
    def authenticate():
        g.user = g.session = g.auth_failure = None
        g.clear_cookie = False
        if request.endpoint in (None, "static"):
            return
        token = request.cookies.get(app.config["COOKIE_NAME"])
        if not token:
            return
        result = session_manager.authenticate_token(token)
        if result.ok:
            g.session, g.user = result.session, result.user
            session_manager.touch_session(result.session, request.remote_addr, request.headers.get("User-Agent"))
        else:
            g.auth_failure = result
            g.clear_cookie = True
            detection_engine.handle_auth_failure(result, ip=request.remote_addr, path=request.path,
                                                 method=request.method)

    @app.before_request
    def csrf_protect():
        if request.method not in ("POST", "PUT", "PATCH", "DELETE") or request.endpoint in (None, "static"):
            return
        if request.path.startswith(CSRF_EXEMPT_PREFIXES):
            return
        submitted = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
        if session_manager.csrf_valid(submitted):
            return
        detection_engine.record_security_event(
            "CSRF_FAILED", user_id=g.user["id"] if g.user else None,
            session_id=g.session["id"] if g.session else None, detail=f"{request.method} {request.path}",
            simulated=bool(g.session and g.session["is_test"]))
        if request.path.startswith("/api/"):
            return jsonify(ok=False, code="CSRF_FAILED", message="CSRF token missing or invalid."), 400
        return render_template("error.html", code=400, title="Form expired",
                               message="Your form token is missing or expired. Reload the page and try again."), 400

    @app.after_request
    def secure_headers(resp):
        if request.endpoint == "static" and request.path.lower().endswith(".js"):
            # Windows' MIME registry maps .js to text/plain; force a browser-executable type.
            resp.headers["Content-Type"] = "application/javascript; charset=utf-8"
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "same-origin")
        resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        resp.headers.setdefault("Content-Security-Policy", CSP)
        _extension_cors(resp)
        if request.endpoint != "static":
            resp.headers["Cache-Control"] = "no-store"
        if g.get("clear_cookie"):
            session_manager.clear_session_cookie(resp)
        return resp

    def _extension_cors(resp):
        """CORS for the extension API only, and only for chrome-extension:// pages (or SA_EXTENSION_ORIGINS).
        Safe because /api/ext/ authenticates with a bearer token, never with cookies."""
        origin = request.headers.get("Origin", "")
        if request.path.startswith("/api/ext/") and origin and (
                origin.startswith("chrome-extension://") or origin in app.config["EXTENSION_ORIGINS"]):
            resp.headers["Access-Control-Allow-Origin"] = origin
            resp.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type"
            resp.headers["Access-Control-Allow-Methods"] = "POST, OPTIONS"
            resp.headers["Access-Control-Max-Age"] = "600"
            resp.headers.add("Vary", "Origin")

    # ------------------------------------------------------------------ templating
    @app.context_processor
    def inject_globals():
        return {
            "official_project_name": OFFICIAL_PROJECT_NAME,
            "short_project_name": SHORT_PROJECT_NAME,
            "csrf_token": session_manager.csrf_token,
            "current_user": g.get("user"),
            "current_session": g.get("session"),
            "nav_items": NAV,
            "cookie_secure": app.config["COOKIE_SECURE"],
            "firebase_notifications_enabled": notifications.is_configured(),
            "firebase_web_config": notifications.public_web_config(),
            "chrome_extension_id": app.config["SA_CHROME_EXTENSION_ID"],
            "chrome_store_url": app.config["SA_CHROME_STORE_URL"],
            "chrome_server_origin": app.config["SA_PUBLIC_URL"] or "",
        }

    @app.template_filter("dt")
    def dt_filter(value, fmt="%d %b %Y, %H:%M:%S"):
        return to_local(value, app.config["DISPLAY_UTC_OFFSET_MINUTES"], fmt)

    app.add_template_filter(mask_session_id, "mask")

    @app.template_filter("inc")
    def incident_code(value):
        return f"INC-{int(value):04d}"

    @app.template_filter("label")
    def label_filter(code):
        return detection_engine.event_label(code)

    @app.get("/api/health")
    def health():
        """Lightweight liveness probe used by the 'System Status' indicator on the sign-in pages."""
        return jsonify(ok=True, status="online")

    # --------------------------------------------------------------- blueprints
    from routes import (account, auth, dashboard, devices, events, incidents, mobile, notifications as notification_routes,
                        protection, reports, sessions, simulations)
    for module in (auth, dashboard, sessions, devices, protection, simulations, incidents, events, reports, account,
                   notification_routes, mobile):
        app.register_blueprint(module.bp)

    # ------------------------------------------------------------- error handling
    @app.errorhandler(HTTPException)
    def http_error(err: HTTPException):
        if request.path.startswith("/api/"):
            return jsonify(ok=False, code=err.name.upper().replace(" ", "_"), message=err.description), err.code
        titles = {404: "Page not found", 403: "Access denied", 405: "Method not allowed", 413: "Request too large"}
        return render_template("error.html", code=err.code, title=titles.get(err.code, err.name),
                               message=err.description), err.code

    @app.errorhandler(Exception)
    def unexpected_error(err):  # pragma: no cover - last-resort handler
        app.logger.exception("Unhandled error")
        if request.path.startswith("/api/"):
            return jsonify(ok=False, code="SERVER_ERROR", message="Unexpected server error."), 500
        return render_template("error.html", code=500, title="Something went wrong",
                               message="The server hit an unexpected error. Check the console log."), 500

    return app


app = create_app()

if __name__ == "__main__":
    # Development server only. Use a production WSGI server and HTTPS for real deployments.
    app.run(host="127.0.0.1", port=5000, debug=False)
