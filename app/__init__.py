import hmac
import os
from pathlib import Path
import re
import secrets
from threading import Lock
from time import monotonic

from flask import Flask, abort, g, jsonify, redirect, render_template, request, session, url_for
from sqlalchemy.dialects.sqlite import insert
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

from .intelligence import Intelligence
from .models import Setting, database
from .routes import api

ACCOUNT_KEY = "local_account"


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
    app.config.from_mapping(
        SECRET_KEY=os.getenv("NG_SECRET_KEY"),
        DATABASE=os.getenv("NG_DATABASE") or str(Path(app.instance_path) / "guardian.sqlite3"),
        ABUSEIPDB_API_KEY=os.getenv("ABUSEIPDB_API_KEY"),
        SESSION_COOKIE_NAME="ng_session", SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict", SESSION_COOKIE_SECURE=os.getenv("NG_SECURE_COOKIE") == "1",
        PERMANENT_SESSION_LIFETIME=28800, SESSION_REFRESH_EACH_REQUEST=False,
        MAX_CONTENT_LENGTH=65536, TRUSTED_HOSTS=["localhost", "127.0.0.1", "[::1]"],
    )
    app.config.update(overrides or {})
    secret = app.config["SECRET_KEY"]
    if not secret or len(secret) < 32:
        raise RuntimeError("Set NG_SECRET_KEY. See README.md.")
    path = Path(app.config["DATABASE"]).expanduser().resolve()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    sessions = database(path)
    app.extensions["sessions"] = sessions
    app.extensions["intelligence"] = Intelligence(sessions, app.config["ABUSEIPDB_API_KEY"])
    app.register_blueprint(api)
    login_lock = Lock()
    failures = []

    def csrf_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return session["csrf"]

    @app.before_request
    def protect():
        if request.endpoint == "static":
            return None
        with sessions() as db:
            row = db.get(Setting, ACCOUNT_KEY)
            g.account = row.value if row else None
        authenticated = g.account and session.get("user") == g.account["email"]
        if request.endpoint not in {"login", "register"} and not authenticated:
            if request.path.startswith("/api/"):
                abort(401)
            return redirect(url_for("login" if g.account else "register"))
        if request.method in {"POST", "PATCH", "PUT", "DELETE"}:
            received = request.headers.get("X-CSRF-Token") or request.form.get("csrf", "")
            expected = session.get("csrf", "")
            if not expected or not hmac.compare_digest(received.encode(), expected.encode()):
                abort(403)
        return None

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
            "form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(HTTPException)
    def http_error(error):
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

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if g.account:
            return redirect(url_for("login"))
        message = None
        if request.method == "POST":
            email = email_address(request.form.get("email", ""))
            password = request.form.get("password", "")
            if not email:
                message = "Enter a valid email address."
            elif not 12 <= len(password) <= 512:
                message = "Choose a password between 12 and 512 characters."
            elif password != request.form.get("confirm_password"):
                message = "The passwords did not match."
            else:
                account = {"email": email, "password_hash": generate_password_hash(password)}
                with sessions.begin() as db:
                    db.execute(insert(Setting).values(key=ACCOUNT_KEY, value=account)
                               .on_conflict_do_nothing(index_elements=[Setting.key]))
                session.clear()
                return redirect(url_for("login", registered=1))
        return render_template("register.html", csrf=csrf_token(), message=message), 400 if message else 200

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if not g.account:
            return redirect(url_for("register"))
        if request.method == "GET" and session.get("user") == g.account["email"]:
            return redirect(url_for("dashboard"))
        message, status = None, 200
        if request.method == "POST":
            email = email_address(request.form.get("email", ""))
            password = request.form.get("password", "")
            with login_lock:
                now = monotonic()
                failures[:] = [stamp for stamp in failures if now - stamp < 60]
                if len(failures) >= 6:
                    message, status = "Too many attempts. Try again in one minute.", 429
                elif (len(password) <= 512 and check_password_hash(g.account["password_hash"], password)
                      and email == g.account["email"]):
                    failures.clear()
                    session.clear()
                    session.permanent = True
                    session["user"] = g.account["email"]
                    csrf_token()
                    return redirect(url_for("dashboard"))
                else:
                    failures.append(now)
                    message, status = "Invalid email or password.", 401
        return render_template("login.html", csrf=csrf_token(), message=message,
                               registered=request.args.get("registered") == "1"), status

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.get("/")
    def dashboard():
        return render_template("dashboard.html", csrf=csrf_token(), username=session["user"])

    return app
