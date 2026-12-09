import hmac
import os
from pathlib import Path
import re
import secrets
from threading import BoundedSemaphore, Lock

from flask import Flask, abort, g, jsonify, redirect, render_template, request, session, url_for
from flask.json.provider import DefaultJSONProvider
from sqlalchemy import delete, func, select, text
from werkzeug.exceptions import HTTPException, SecurityError
from werkzeug.middleware.proxy_fix import ProxyFix

from .accounts import Limits, PASSWORDS, TenantStores, digest, migrate_local_account, verify
from .intelligence import Intelligence
from .models import Account, WebSession, database, utc_now
from .routes import api
from .sensor import Uploads, sensor_api

SESSION_SECONDS = 8 * 3600


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON fields are not accepted.")
        result[key] = value
    return result


class StrictJSON(DefaultJSONProvider):
    def loads(self, value, **kwargs):
        return super().loads(value, object_pairs_hook=unique_fields, **kwargs)


def email_address(value):
    email = value.strip().lower()
    local, _, domain = email.rpartition("@")
    if (len(email) > 254 or not 1 <= len(local) <= 64 or "." not in domain
            or any(not re.fullmatch(r"[a-z0-9!#$%&'*+/=?^_`{|}~-]+", part)
                   for part in local.split("."))
            or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                   for label in domain.split("."))):
        return None
    return email


def create_app(overrides=None):
    app = Flask(__name__, instance_relative_config=True)
    app.json = StrictJSON(app)
    hosted = os.getenv("NG_HOSTED") == "1"
    app.config.from_mapping(
        HOSTED=hosted, SECRET_KEY=os.getenv("NG_SECRET_KEY"),
        INVITE_CODE=os.getenv("NG_INVITE_CODE"), PUBLIC_HOST=os.getenv("NG_PUBLIC_HOST") or os.getenv("RENDER_EXTERNAL_HOSTNAME"),
        DATABASE=os.getenv("NG_DATABASE") or (None if hosted else str(Path(app.instance_path) / "guardian.sqlite3")),
        ABUSEIPDB_API_KEY=os.getenv("ABUSEIPDB_API_KEY"),
        SESSION_COOKIE_NAME="ng_session", SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict", SESSION_COOKIE_SECURE=os.getenv("NG_SECURE_COOKIE") == "1",
        PERMANENT_SESSION_LIFETIME=SESSION_SECONDS, SESSION_REFRESH_EACH_REQUEST=False,
        MAX_CONTENT_LENGTH=65536, MAX_FORM_MEMORY_SIZE=16384, MAX_FORM_PARTS=16,
        TRUSTED_HOSTS=["localhost", "127.0.0.1", "[::1]"],
    )
    app.config.update(overrides or {})
    hosted = app.config["HOSTED"]
    if not app.secret_key or len(app.secret_key) < 32:
        raise RuntimeError("Set NG_SECRET_KEY to a random secret of at least 32 characters.")
    if not app.config["DATABASE"]:
        raise RuntimeError("Set NG_DATABASE to a SQLite file on the persistent disk.")
    if hosted:
        hostname, invite = app.config["PUBLIC_HOST"], app.config["INVITE_CODE"]
        if not hostname or not re.fullmatch(r"[a-z0-9][a-z0-9.\-]{1,252}", hostname):
            raise RuntimeError("Set NG_PUBLIC_HOST to the public hostname or deploy on Render.")
        if not invite or len(invite) < 24:
            raise RuntimeError("Set NG_INVITE_CODE to a random value of at least 24 characters.")
        trusted_hosts = [hostname, "localhost", "127.0.0.1", "[::1]"]
        render_host = os.getenv("RENDER_EXTERNAL_HOSTNAME")
        if render_host and render_host != hostname:
            trusted_hosts.append(render_host)
        app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_NAME="__Host-ng_session",
                          TRUSTED_HOSTS=trusted_hosts)
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)
    path = Path(app.config["DATABASE"]).expanduser().resolve()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    sessions = database(path)
    api_key = app.config["ABUSEIPDB_API_KEY"]
    app.extensions["sessions"] = sessions
    app.extensions["intelligence"] = Intelligence(sessions, api_key)
    app.extensions["limits"] = limits = Limits()
    if hosted:
        app.extensions["tenant_stores"] = TenantStores(path.parent / "accounts", api_key)
        app.extensions["uploads"] = Uploads()
    else:
        migrate_local_account(sessions)
    app.register_blueprint(api)
    app.register_blueprint(sensor_api)
    registration_lock = Lock()
    password_slots = BoundedSemaphore(2)
    dummy_hash = PASSWORDS.hash(secrets.token_urlsafe(32))

    def csrf_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return session["csrf"]

    @app.before_request
    def protect():
        if isinstance(request.routing_exception, SecurityError):
            raise request.routing_exception
        if request.endpoint in {"static", "health"}:
            return None
        if any(len(values) > 1 for _, values in request.args.lists()):
            abort(400, "Duplicate query parameters are not accepted.")
        if request.endpoint == "sensor.ingest":
            return None
        if request.mimetype == "multipart/form-data":
            abort(415)
        if any(len(values) > 1 for _, values in request.form.lists()):
            abort(400, "Duplicate form fields are not accepted.")
        g.account = None
        token = session.get("sid")
        if token:
            with sessions() as db:
                g.account = db.scalar(select(Account).join(WebSession).where(
                    WebSession.digest == digest(token), WebSession.expires > utc_now()))
        public = request.endpoint in {"login", "register"}
        if not public and not g.account:
            if request.path.startswith("/api/"):
                abort(401)
            if not hosted:
                with sessions() as db:
                    if db.scalar(select(Account.id).limit(1)) is None:
                        return redirect(url_for("register"))
            return redirect(url_for("login"))
        if request.method in {"POST", "PATCH", "PUT", "DELETE"}:
            received = request.headers.get("X-CSRF-Token") or request.form.get("csrf", "")
            expected = session.get("csrf", "")
            if not expected or not hmac.compare_digest(received.encode(), expected.encode()):
                abort(403)
        if g.account:
            if hosted:
                g.telemetry, g.intelligence = app.extensions["tenant_stores"].get(g.account.id)
            else:
                g.telemetry = sessions
                g.intelligence = app.extensions["intelligence"]
            if request.path.startswith("/api/"):
                rules = [(("browser", g.account.id), 180, 60)]
                if request.endpoint in {"api.resolve", "api.reputation", "api.report"}:
                    rules.append((("expensive", g.account.id), 12, 60))
                if not limits.allow(rules):
                    abort(429)
        return None

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        if hosted:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    @app.errorhandler(HTTPException)
    def http_error(error):
        if isinstance(error, SecurityError):
            return "Invalid request host.", 400
        if request.path.startswith("/api/"):
            return jsonify(error=error.description), error.code
        return render_template("error.html", code=error.code, message=error.description), error.code

    @app.errorhandler(ValueError)
    def invalid(error):
        if request.path.startswith("/api/"):
            return jsonify(error=str(error)), 400
        return render_template("error.html", code=400, message="Invalid request."), 400

    @app.errorhandler(500)
    def internal_error(_error):
        if request.path.startswith("/api/"):
            return jsonify(error="The server could not complete the request."), 500
        return render_template("error.html", code=500, message="The server could not complete the request."), 500

    # Log the failure class without request parameters, paths or exception values.
    def log_exception(info):
        app.logger.error("Request failed (%s)", info[0].__name__)

    app.log_exception = log_exception

    @app.get("/healthz")
    def health():
        with sessions() as db:
            db.execute(text("SELECT 1"))
        return jsonify(status="ok")

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if g.account:
            return redirect(url_for("dashboard"))
        if not hosted:
            with sessions() as db:
                if db.scalar(select(Account.id).limit(1)):
                    return redirect(url_for("login"))
        message, status = None, 200
        if request.method == "POST":
            email = email_address(request.form.get("email", ""))
            name = request.form.get("name", "").strip()
            password = request.form.get("password", "")
            invite = request.form.get("invite", "")
            if not limits.allow([(("register", request.remote_addr), 8, 600), ("registration", 60, 600)]):
                abort(429)
            if hosted and not hmac.compare_digest(invite.encode(), app.config["INVITE_CODE"].encode()):
                message, status = "The registration code is incorrect.", 400
            elif not email or not 2 <= len(name) <= 100 or not name.isprintable():
                message, status = "Enter your full name and a valid email address.", 400
            elif not 12 <= len(password) <= 512 or not password.strip() or password.casefold() == email:
                message, status = "Use 12–512 characters and choose a password different from your email.", 400
            elif password != request.form.get("confirm_password"):
                message, status = "The passwords did not match.", 400
            elif not password_slots.acquire(blocking=False):
                abort(429)
            else:
                try:
                    with registration_lock, sessions.begin() as db:
                        account_count = db.scalar(select(func.count()).select_from(Account))
                        existing = db.scalar(select(Account.id).where(Account.email == email))
                        if not existing and account_count < (20 if hosted else 1):
                            db.add(Account(id=secrets.token_hex(16), email=email, name=name,
                                           password_hash=PASSWORDS.hash(password)))
                        elif not existing and hosted:
                            message, status = "Registration is currently full.", 503
                finally:
                    password_slots.release()
                if not message:
                    session.clear()
                    return redirect(url_for("login", registered=1))
        return render_template("register.html", csrf=csrf_token(), message=message, hosted=hosted), status

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.account:
            return redirect(url_for("dashboard"))
        if not hosted:
            with sessions() as db:
                if db.scalar(select(Account.id).limit(1)) is None:
                    return redirect(url_for("register"))
        message, status = None, 200
        if request.method == "POST":
            email = email_address(request.form.get("email", ""))
            password = request.form.get("password", "")
            if not limits.allow([(("login", request.remote_addr), 8, 60),
                                 (("login-email", email), 12, 60), ("login-global", 100, 60)]):
                return render_template("login.html", csrf=csrf_token(), hosted=hosted,
                                       message="Too many attempts. Try again in one minute."), 429
            if not password_slots.acquire(blocking=False):
                abort(429)
            try:
                with sessions.begin() as db:
                    account = db.scalar(select(Account).where(Account.email == email))
                    valid = len(password) <= 512 and verify(account.password_hash if account else dummy_hash, password)
                    if account and valid:
                        if account.password_hash.startswith("scrypt:") or PASSWORDS.check_needs_rehash(account.password_hash):
                            account.password_hash = PASSWORDS.hash(password)
                        token = secrets.token_urlsafe(32)
                        now = utc_now()
                        db.execute(delete(WebSession).where(WebSession.expires <= now))
                        db.add(WebSession(digest=digest(token), account_id=account.id, expires=now + SESSION_SECONDS))
                    else:
                        token = None
            finally:
                password_slots.release()
            if token:
                session.clear()
                session.permanent = True
                session["sid"] = token
                csrf_token()
                return redirect(url_for("dashboard"))
            message, status = "Invalid email or password.", 401
        return render_template("login.html", csrf=csrf_token(), message=message, hosted=hosted,
                               registered=request.args.get("registered") == "1"), status

    @app.post("/logout")
    def logout():
        with sessions.begin() as db:
            db.execute(delete(WebSession).where(WebSession.digest == digest(session["sid"])))
        session.clear()
        return redirect(url_for("login"))

    @app.get("/")
    def dashboard():
        return render_template("dashboard.html", csrf=csrf_token(), username=g.account.name, hosted=hosted)

    @app.get("/api/profile")
    def profile():
        return jsonify(name=g.account.name, email=g.account.email, hosted=hosted,
                       collector_connected=bool(g.account.agent_digest))

    return app
