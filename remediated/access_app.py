"""Authorization remediation: signed identity; roles reloaded from the database."""
import sqlite3

from flask import abort, redirect, render_template, request, session, url_for

from .security import authenticate, base_app, current_user, prepare_auth


def create_app(config=None):
    app = base_app(__name__, config)
    prepare_auth(app)

    @app.get("/")
    @app.get("/lab")
    def index():
        return render_template("login.html", title="Remediated access control", action="/lab/login")

    @app.route("/lab/login", methods=["GET", "POST"])
    def login():
        try:
            if request.method == "POST":
                user = authenticate(app, request.form.get("username", ""), request.form.get("password", ""))
                # Clear any prior identity even after an unsuccessful login attempt.
                session.clear()
                if not user:
                    return render_template("result.html", message="Invalid credentials"), 401
                session["username"] = user["username"]
                session.permanent = True
                return redirect(url_for("login"), code=303)
            user = current_user(app)
        except sqlite3.Error:
            app.logger.error("Authentication database unavailable")
            return render_template("result.html", message="Service temporarily unavailable"), 503
        if not user:
            abort(401)
        message = "Admin access granted (synthetic demonstration)" if user["is_admin"] else "Welcome back!"
        return render_template("result.html", username=user["username"], message=message)

    @app.get("/admin")
    def admin():
        try:
            user = current_user(app)
        except sqlite3.Error:
            abort(503)
        if not user:
            abort(401)
        if not user["is_admin"]:
            abort(403)
        return render_template("result.html", username=user["username"], message="Admin access granted (synthetic demonstration)")

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("index"), code=303)

    return app
