import os
import secrets
from datetime import timedelta
from functools import wraps

from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from admin_service import (
    authenticate_admin,
    get_dashboard_data,
    resolve_alert,
    unblock_source,
)
from auth_service import attempt_login
from database import DEMO_USERS, initialize_database
from upload_service import (
    UploadAnalysisError,
    analyze_uploaded_log,
)


def create_csrf_token() -> str:
    """Create a token used to protect administrator forms."""

    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_urlsafe(32)

    return session["_csrf_token"]


def validate_csrf_token() -> None:
    """Reject a form if its security token is missing or incorrect."""

    expected_token = session.get("_csrf_token")
    submitted_token = request.form.get("csrf_token", "")

    if (
            expected_token is None
            or not submitted_token
            or not secrets.compare_digest(
        expected_token,
        submitted_token,
    )
    ):
        abort(400)


def admin_required(view_function):
    """Require an authenticated administrator session."""

    @wraps(view_function)
    def wrapped_view(*args, **kwargs):
        if not session.get("admin_authenticated"):
            return redirect(url_for("admin_login"))

        return view_function(*args, **kwargs)

    return wrapped_view


def create_app() -> Flask:
    """Create and configure the Flask web application."""

    app = Flask(__name__)

    app.config["SECRET_KEY"] = (
            os.environ.get("PROJECT_THREAT_SECRET_KEY")
            or secrets.token_hex(32)
    )

    app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

    app.permanent_session_lifetime = timedelta(minutes=30)

    initialize_database()

    app.jinja_env.globals["csrf_token"] = create_csrf_token

    @app.get("/")
    def home():
        return render_template("home.html")

    @app.route("/simulator", methods=["GET", "POST"])
    def simulator():
        result = None

        selected_username = request.form.get("username", "")
        selected_ip = request.form.get(
            "source_ip",
            "203.0.113.50",
        )

        if request.method == "POST":
            password = request.form.get("password", "")

            if not selected_username or not password or not selected_ip:
                result = {
                    "status": "error",
                    "title": "Missing information",
                    "message": "Complete all three fields and try again.",
                }
            else:
                try:
                    result = attempt_login(
                        username=selected_username,
                        password=password,
                        source_ip=selected_ip,
                    )
                except ValueError as error:
                    result = {
                        "status": "error",
                        "title": "Invalid source IP",
                        "message": str(error),
                    }

        demo_accounts = [
            {
                "username": username,
                "password": password,
            }
            for username, password, role in DEMO_USERS
            if role == "user"
        ]

        return render_template(
            "user_login.html",
            result=result,
            demo_accounts=demo_accounts,
            selected_username=selected_username,
            selected_ip=selected_ip,
        )

    @app.route("/admin", methods=["GET", "POST"])
    def admin_login():
        if session.get("admin_authenticated"):
            return redirect(url_for("admin_dashboard"))

        error = None

        if request.method == "POST":
            validate_csrf_token()

            username = request.form.get("username", "")
            password = request.form.get("password", "")

            if authenticate_admin(username, password):
                session.clear()
                session["admin_authenticated"] = True
                session["admin_username"] = username.strip()
                session.permanent = True

                return redirect(url_for("admin_dashboard"))

            error = "The administrator credentials were incorrect."

        return render_template(
            "admin_login.html",
            error=error,
        )

    @app.get("/admin/dashboard")
    @admin_required
    def admin_dashboard():
        dashboard_data = get_dashboard_data()

        return render_template(
            "admin_dashboard.html",
            summary=dashboard_data["summary"],
            attempts=dashboard_data["attempts"],
            alerts=dashboard_data["alerts"],
            blocks=dashboard_data["blocks"],
        )

    @app.route("/admin/log-analysis", methods=["GET", "POST"])
    @admin_required
    def log_analysis():
        analysis = None
        error = None

        if request.method == "POST":
            validate_csrf_token()

            uploaded_file = request.files.get("log_file")

            try:
                analysis = analyze_uploaded_log(uploaded_file)
            except UploadAnalysisError as upload_error:
                error = str(upload_error)

        return render_template(
            "upload_logs.html",
            analysis=analysis,
            error=error,
        )

    @app.post("/admin/blocks/<int:block_id>/remove")
    @admin_required
    def remove_block(block_id: int):
        validate_csrf_token()

        if unblock_source(block_id):
            flash("The source IP was unblocked.", "success")
        else:
            flash("The block was already inactive.", "warning")

        return redirect(url_for("admin_dashboard"))

    @app.post("/admin/alerts/<int:alert_id>/resolve")
    @admin_required
    def resolve_alert_route(alert_id: int):
        validate_csrf_token()

        if resolve_alert(alert_id):
            flash("The alert was marked as resolved.", "success")
        else:
            flash("The alert was already resolved.", "warning")

        return redirect(url_for("admin_dashboard"))

    @app.post("/admin/logout")
    @admin_required
    def admin_logout():
        validate_csrf_token()
        session.clear()

        return redirect(url_for("admin_login"))

    @app.errorhandler(413)
    def uploaded_file_too_large(_error):
        return (
            "The uploaded file exceeds the 2 MB size limit.",
            413,
        )

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)