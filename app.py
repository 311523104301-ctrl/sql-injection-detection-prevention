import csv
import io
from datetime import datetime
from functools import wraps

from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, Response
)
from werkzeug.security import check_password_hash

from config import SECRET_KEY
from database import get_connection, init_database, log_event
from ml.detector import analyze, model_metadata
from security import is_rate_limited

app = Flask(__name__)
app.secret_key = SECRET_KEY

def client_ip():
    return request.headers.get("X-Forwarded-For", request.remote_addr or "unknown").split(",")[0].strip()

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in first.", "warning")
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        if session.get("role") != "admin":
            flash("Administrator access required.", "danger")
            return redirect(url_for("dashboard"))
        return fn(*args, **kwargs)
    return wrapper

def inspect_input(value, endpoint):
    result = analyze(value)
    action = "BLOCKED" if result["detected"] else "ALLOWED"

    if is_rate_limited(client_ip()):
        result.update({
            "detected": True,
            "detection_type": "Rate Limit",
            "severity": "HIGH",
            "risk_score": 1.0,
        })
        action = "BLOCKED"

    log_event({
        "ip_address": client_ip(),
        "endpoint": endpoint,
        "method": request.method,
        "input_value": value,
        "detection_type": result["detection_type"],
        "severity": result["severity"],
        "risk_score": result["risk_score"],
        "action": action,
        "ml_probability": result["ml_probability"],
        "anomaly_score": result["anomaly_score"],
    })
    return result, action

@app.route("/")
def index():
    return render_template("index.html", model=model_metadata())

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        result, action = inspect_input(username, "/login")
        if action == "BLOCKED":
            flash("Suspicious input detected and the request was blocked.", "danger")
            return render_template("login.html")

        connection = get_connection()
        user = connection.execute("""
            SELECT id, username, password_hash, role
            FROM users
            WHERE username = ?
        """, (username,)).fetchone()

        success = bool(user and check_password_hash(user["password_hash"], password))

        connection.execute("""
            INSERT INTO login_attempts(username, success, ip_address)
            VALUES (?, ?, ?)
        """, (username, int(success), client_ip()))
        connection.commit()
        connection.close()

        if success:
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            flash("Login successful.", "success")
            return redirect(url_for("dashboard"))

        flash("Invalid username or password.", "danger")

    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    flash("Logged out.", "info")
    return redirect(url_for("index"))

@app.route("/dashboard")
@login_required
def dashboard():
    connection = get_connection()

    stats = {
        "total": connection.execute("SELECT COUNT(*) c FROM security_events").fetchone()["c"],
        "blocked": connection.execute("SELECT COUNT(*) c FROM security_events WHERE action='BLOCKED'").fetchone()["c"],
        "high": connection.execute("SELECT COUNT(*) c FROM security_events WHERE severity='HIGH'").fetchone()["c"],
        "medium": connection.execute("SELECT COUNT(*) c FROM security_events WHERE severity='MEDIUM'").fetchone()["c"],
    }

    recent = connection.execute("""
        SELECT * FROM security_events ORDER BY id DESC LIMIT 12
    """).fetchall()

    connection.close()
    return render_template("dashboard.html", stats=stats, recent=recent)

@app.route("/search", methods=["POST"])
@login_required
def search():
    term = request.form.get("search", "").strip()
    result, action = inspect_input(term, "/search")

    if action == "BLOCKED":
        flash(
            f"Request blocked. Detection: {result['detection_type']} "
            f"(risk {result['risk_score']:.0%}).",
            "danger"
        )
        return redirect(url_for("dashboard"))

    connection = get_connection()

    # Primary SQLi defense: parameterized query.
    results = connection.execute("""
        SELECT id, username, role, created_at
        FROM users
        WHERE username LIKE ?
    """, (f"%{term}%",)).fetchall()

    connection.close()

    return render_template(
        "search_result.html",
        term=term,
        results=results,
        analysis=result
    )

@app.route("/logs")
@admin_required
def logs():
    connection = get_connection()
    rows = connection.execute("""
        SELECT * FROM security_events ORDER BY id DESC LIMIT 250
    """).fetchall()
    connection.close()
    return render_template("logs.html", logs=rows)

@app.route("/model")
@admin_required
def model():
    return render_template("model.html", metadata=model_metadata())

@app.route("/incidents")
@admin_required
def incidents():
    connection = get_connection()
    rows = connection.execute("""
        SELECT * FROM incidents ORDER BY id DESC LIMIT 100
    """).fetchall()
    connection.close()
    return render_template("incidents.html", incidents=rows)

@app.route("/incidents/create", methods=["POST"])
@admin_required
def create_incident():
    title = request.form.get("title", "Security incident")
    severity = request.form.get("severity", "MEDIUM")
    description = request.form.get("description", "")

    connection = get_connection()
    connection.execute("""
        INSERT INTO incidents(title, severity, description)
        VALUES (?, ?, ?)
    """, (title, severity, description))
    connection.commit()
    connection.close()

    flash("Incident report created.", "success")
    return redirect(url_for("incidents"))

@app.route("/export")
@admin_required
def export():
    connection = get_connection()
    rows = connection.execute("""
        SELECT * FROM security_events ORDER BY id DESC
    """).fetchall()
    connection.close()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "id", "timestamp", "ip_address", "endpoint", "method",
        "input_value", "detection_type", "severity", "risk_score",
        "action", "ml_probability", "anomaly_score"
    ])

    for row in rows:
        writer.writerow([row[k] for k in row.keys()])

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition":
                f"attachment; filename=security_events_{datetime.now():%Y%m%d_%H%M%S}.csv"
        },
    )

@app.errorhandler(404)
def not_found(error):
    return render_template("error.html", code=404, message="Page not found."), 404

with app.app_context():
    init_database()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
