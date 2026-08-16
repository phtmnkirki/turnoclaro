import os
import re
import secrets
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from functools import wraps

from argon2 import PasswordHasher
from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY", "dev-only-change-me"),
    DATABASE_PATH=os.environ.get("DATABASE_PATH", os.path.join(os.path.dirname(__file__), "data", "turnoclaro.sqlite3")),
    MAX_CONTENT_LENGTH=1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
)
ph = PasswordHasher()
LOGIN_WINDOW = {}

def db():
    if "db" not in g:
        os.makedirs(os.path.dirname(app.config["DATABASE_PATH"]), exist_ok=True)
        g.db = sqlite3.connect(app.config["DATABASE_PATH"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db

@app.teardown_appcontext
def close_db(_error=None):
    connection = g.pop("db", None)
    if connection:
        connection.close()

def init_db():
    with app.app_context():
        db().executescript("""
        CREATE TABLE IF NOT EXISTS users (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          email TEXT UNIQUE NOT NULL,
          password_hash TEXT NOT NULL,
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS appointments (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          service TEXT NOT NULL,
          appointment_date TEXT NOT NULL,
          notes TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL
        );
        """)
        demo = db().execute("SELECT id FROM users WHERE email = ?", ("demo@turnoclaro.local",)).fetchone()
        if not demo:
            db().execute("INSERT OR IGNORE INTO users(email, password_hash, created_at) VALUES (?, ?, ?)",
                         ("demo@turnoclaro.local", ph.hash("TurnoClaro#2026"), datetime.now(timezone.utc).isoformat()))
            db().commit()

def csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token

@app.context_processor
def inject_globals():
    return {"csrf_token": csrf_token, "current_user": g.get("current_user")}

@app.before_request
def load_user():
    user_id = session.get("user_id")
    g.current_user = db().execute("SELECT id, email FROM users WHERE id = ?", (user_id,)).fetchone() if user_id else None
    if request.method == "POST":
        supplied = request.form.get("csrf_token", "")
        if not supplied or not secrets.compare_digest(supplied, session.get("csrf_token", "")):
            abort(400, description="CSRF token invalido")

def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not g.current_user:
            flash("Inicia sesion para continuar.", "warning")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped

def valid_email(value):
    return bool(re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}", value or ""))

def validate_appointment(form):
    service = form.get("service", "").strip()
    appointment_date = form.get("appointment_date", "").strip()
    notes = form.get("notes", "").strip()
    if len(service) < 3 or len(service) > 80:
        return None, "El servicio debe tener entre 3 y 80 caracteres."
    try:
        parsed = datetime.strptime(appointment_date, "%Y-%m-%dT%H:%M")
        if parsed < datetime.now() + timedelta(minutes=30):
            return None, "El turno debe agendarse con al menos 30 minutos de anticipacion."
    except ValueError:
        return None, "La fecha del turno no es valida."
    if len(notes) > 500:
        return None, "Las notas no pueden superar 500 caracteres."
    return (service, appointment_date, notes), None

@app.after_request
def security_headers(response):
    response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self'; form-action 'self'; frame-ancestors 'none'"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store" if request.endpoint in {"login", "register", "logout", "create_appointment"} else "private, max-age=30"
    return response

@app.get("/")
def index():
    return render_template("index.html", appointments=[])

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not valid_email(email) or len(password) < 10 or len(password) > 128:
            flash("Usa un correo valido y una contrasena de 10 a 128 caracteres.", "error")
        else:
            try:
                db().execute("INSERT INTO users(email, password_hash, created_at) VALUES (?, ?, ?)",
                             (email, ph.hash(password), datetime.now(timezone.utc).isoformat()))
                db().commit()
                flash("Cuenta creada. Ya puedes iniciar sesion.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("No se pudo crear la cuenta.", "error")
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        ip = request.remote_addr or "unknown"
        now = time.time()
        attempts = [stamp for stamp in LOGIN_WINDOW.get(ip, []) if now - stamp < 300]
        if len(attempts) >= 10:
            flash("Demasiados intentos. Espera unos minutos.", "error")
            return render_template("login.html"), 429
        attempts.append(now)
        LOGIN_WINDOW[ip] = attempts
        email, password = request.form.get("email", "").strip().lower(), request.form.get("password", "")
        user = db().execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        try:
            valid = user and ph.verify(user["password_hash"], password)
        except Exception:
            valid = False
        if valid:
            session.clear()
            session["user_id"] = user["id"]
            session["csrf_token"] = secrets.token_urlsafe(32)
            return redirect(url_for("dashboard"))
        flash("Correo o contrasena incorrectos.", "error")
    return render_template("login.html")

@app.post("/logout")
@login_required
def logout():
    session.clear()
    flash("Sesion cerrada.", "success")
    return redirect(url_for("index"))

@app.get("/dashboard")
@login_required
def dashboard():
    appointments = db().execute("SELECT * FROM appointments WHERE user_id = ? ORDER BY appointment_date", (g.current_user["id"],)).fetchall()
    return render_template("dashboard.html", appointments=appointments)

@app.post("/appointments")
@login_required
def create_appointment():
    values, error = validate_appointment(request.form)
    if error:
        flash(error, "error")
    else:
        db().execute("INSERT INTO appointments(user_id, service, appointment_date, notes, created_at) VALUES (?, ?, ?, ?, ?)",
                     (g.current_user["id"], *values, datetime.now(timezone.utc).isoformat()))
        db().commit()
        flash("Turno creado correctamente.", "success")
    return redirect(url_for("dashboard"))

@app.post("/appointments/<int:appointment_id>/delete")
@login_required
def delete_appointment(appointment_id):
    db().execute("DELETE FROM appointments WHERE id = ? AND user_id = ?", (appointment_id, g.current_user["id"]))
    db().commit()
    flash("Turno cancelado.", "success")
    return redirect(url_for("dashboard"))

with app.app_context():
    init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
