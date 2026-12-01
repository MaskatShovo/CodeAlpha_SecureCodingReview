"""Shared authentication controls. Not a production identity provider."""
from contextlib import closing
from datetime import timedelta
import hmac
import os
from pathlib import Path
import secrets
import sqlite3

from flask import Flask, abort, request, session
from werkzeug.security import check_password_hash, generate_password_hash


def base_app(name, config=None):
    app = Flask(name, template_folder=str(Path(__file__).with_name("templates")))
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("REVIEW_SECRET_KEY"),
        DATABASE=os.environ.get("REVIEW_DATABASE", str(Path(app.instance_path) / "review.db")),
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=20),
        MAX_CONTENT_LENGTH=16 * 1024,
    )
    if config:
        app.config.update(config)
    key = app.config["SECRET_KEY"]
    if not isinstance(key, (str, bytes)) or len(key) < 32:
        raise ValueError("Provide REVIEW_SECRET_KEY with at least 32 random characters")

    @app.before_request
    def protect_forms():
        if request.method == "POST":
            expected = session.get("csrf_token")
            supplied = request.form.get("csrf_token", "")
            if not expected or not hmac.compare_digest(expected.encode(), supplied.encode()):
                abort(400, "Invalid form token")

    @app.context_processor
    def form_context():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)
        return {"csrf_token": session["csrf_token"]}

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/health")
    def health():
        return "OK", 200

    return app


def init_database(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("""CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY, password_hash TEXT NOT NULL,
            is_admin INTEGER NOT NULL CHECK (is_admin IN (0, 1)))""")


def add_user(path, username, password, is_admin=False):
    if not username or len(username) > 80 or len(password) < 12 or len(password) > 256:
        raise ValueError("Use a username of 1-80 characters and a password of 12-256 characters")
    password_hash = generate_password_hash(password, method="scrypt")
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("INSERT INTO users VALUES (?, ?, ?)", (username, password_hash, int(is_admin)))


def authenticate(app, username, password):
    if not username or len(username) > 80 or not password or len(password) > 256:
        return None
    with closing(sqlite3.connect(app.config["DATABASE"])) as db:
        db.row_factory = sqlite3.Row
        user = db.execute(
            "SELECT username, password_hash, is_admin FROM users WHERE username = ?", (username,)
        ).fetchone()
    # Equal-cost hashing also applies to unknown usernames.
    password_hash = user["password_hash"] if user else app.config["DUMMY_HASH"]
    valid = check_password_hash(password_hash, password)
    return dict(user) if user and valid else None


def prepare_auth(app):
    app.config["DUMMY_HASH"] = generate_password_hash(secrets.token_urlsafe(32), method="scrypt")


def current_user(app):
    username = session.get("username")
    if not username:
        return None
    with closing(sqlite3.connect(app.config["DATABASE"])) as db:
        db.row_factory = sqlite3.Row
        user = db.execute("SELECT username, is_admin FROM users WHERE username = ?", (username,)).fetchone()
    return dict(user) if user else None
