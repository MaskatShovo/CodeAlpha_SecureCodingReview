"""SQL login remediation: bound parameters, hashes, and generic errors."""
import sqlite3

from flask import render_template, request

from .security import authenticate, base_app, prepare_auth


def create_app(config=None):
    app = base_app(__name__, config)
    prepare_auth(app)

    @app.get("/")
    def index():
        return render_template("login.html", title="Remediated SQL login", action="/lab")

    @app.route("/lab", methods=["GET", "POST"])
    def lab():
        if request.method == "POST":
            try:
                user = authenticate(app, request.form.get("username", ""), request.form.get("password", ""))
            except sqlite3.Error:
                app.logger.error("Authentication database unavailable")
                return render_template("result.html", message="Service temporarily unavailable"), 503
            if user:
                return render_template("result.html", message="Login successful", username=user["username"])
            return render_template("result.html", message="Invalid credentials"), 401
        return render_template("login.html", title="Remediated SQL login", action="/lab")

    return app
