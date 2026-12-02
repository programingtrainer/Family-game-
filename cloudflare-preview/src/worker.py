import hmac
import json
import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode
from types import SimpleNamespace

from flask import Flask, abort, redirect, render_template, request, session, url_for
from flask_login import LoginManager, current_user, login_required, login_user, logout_user
from flask.sessions import SessionInterface, SessionMixin
from js import Object, fetch
from pyodide.ffi import run_sync, to_js
from werkzeug.security import check_password_hash, generate_password_hash
from workers import wsgi

from store import D1Store, UserRecord


app = Flask(__name__)
app.config.update(
    PERMANENT_SESSION_LIFETIME=timedelta(days=7),
    SESSION_COOKIE_NAME="fg_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_PATH="/",
)
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"


def _env():
    return request.environ["workers.env"]


def _store():
    return D1Store(_env().DB)


class D1Session(dict, SessionMixin):
    def __init__(self, initial=None, sid=None, new=False):
        super().__init__(initial or {})
        self.sid = sid or secrets.token_urlsafe(32)
        self.new = new
        self.modified = new

    def __setitem__(self, key, value):
        self.modified = True
        super().__setitem__(key, value)

    def __delitem__(self, key):
        self.modified = True
        super().__delitem__(key)

    def clear(self):
        self.modified = True
        super().clear()

    def pop(self, key, *args):
        self.modified = True
        return super().pop(key, *args)

    def update(self, *args, **kwargs):
        self.modified = True
        super().update(*args, **kwargs)


class D1SessionInterface(SessionInterface):
    """Opaque, high-entropy session IDs backed by D1; no signing secret in source."""

    session_class = D1Session

    def open_session(self, app, req):
        cookie_name = app.config["SESSION_COOKIE_NAME"]
        sid = req.cookies.get(cookie_name)
        if sid and len(sid) == 43:
            try:
                db = D1Store(req.environ["workers.env"].DB)
                row = db.first(
                    "SELECT data, expires_at FROM app_session WHERE id = ? LIMIT 1",
                    sid,
                )
                if row:
                    expiry = datetime.fromisoformat(str(row["expires_at"]).replace("Z", "+00:00"))
                    if expiry.tzinfo is None:
                        expiry = expiry.replace(tzinfo=timezone.utc)
                    if expiry > datetime.now(timezone.utc):
                        payload = json.loads(row["data"])
                        if isinstance(payload, dict):
                            return self.session_class(payload, sid=sid)
                    db.run("DELETE FROM app_session WHERE id = ?", sid)
            except Exception:
                app.logger.exception("Could not restore D1 session")
        return self.session_class(new=True)

    def save_session(self, app, flask_session, response):
        name = app.config["SESSION_COOKIE_NAME"]
        db = D1Store(request.environ["workers.env"].DB)

        if not flask_session:
            if flask_session.modified:
                db.run("DELETE FROM app_session WHERE id = ?", flask_session.sid)
                response.delete_cookie(name, path="/", secure=True, httponly=True, samesite="Lax")
            return

        expires_at = (datetime.now(timezone.utc) + timedelta(days=7)).isoformat()
        data = json.dumps(dict(flask_session), ensure_ascii=False, separators=(",", ":"))
        db.run(
            """INSERT INTO app_session (id, data, expires_at)
               VALUES (?, ?, ?)
               ON CONFLICT(id) DO UPDATE SET
                 data = excluded.data,
                 expires_at = excluded.expires_at""",
            flask_session.sid,
            data,
            expires_at,
        )
        response.set_cookie(
            name,
            flask_session.sid,
            max_age=7 * 24 * 60 * 60,
            httponly=True,
            secure=True,
            samesite="Lax",
            path="/",
        )


app.session_interface = D1SessionInterface()


@login_manager.user_loader
def load_user(user_id):
    try:
        user = _store().get_user(int(user_id))
        return user if user and not user.is_blocked else None
    except (TypeError, ValueError):
        return None


def csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


@app.context_processor
def inject_template_values():
    return {
        "csrf_token": csrf_token,
        "turnstile_site_key": str(getattr(_env(), "TURNSTILE_SITE_KEY", "") or ""),
    }


@app.before_request
def protect_unsafe_requests():
    if request.method not in {"POST", "PUT", "PATCH", "DELETE"}:
        return
    supplied = request.form.get("csrf_token") or request.headers.get("X-CSRFToken")
    expected = session.get("_csrf_token")
    if (
        not isinstance(supplied, str)
        or not isinstance(expected, str)
        or not hmac.compare_digest(supplied, expected)
    ):
        abort(400, description="Invalid or missing CSRF token")


@app.after_request
def security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Cache-Control", "no-store") if request.endpoint in {"login", "signup"} else None
    response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


def _plain(value):
    converter = getattr(value, "to_py", None)
    return converter() if callable(converter) else value


def verify_turnstile(token, expected_action):
    env = _env()
    secret = str(getattr(env, "TURNSTILE_SECRET_KEY", "") or "")
    if not secret or not getattr(env, "TURNSTILE_SITE_KEY", ""):
        return False
    if not isinstance(token, str) or not token or len(token) > 2048:
        return False
    body = urlencode({"secret": secret, "response": token}).encode("ascii")
    options = to_js(
        {
            "method": "POST",
            "headers": {"Content-Type": "application/x-www-form-urlencoded"},
            "body": body.decode("ascii"),
        },
        dict_converter=Object.fromEntries,
    )
    try:
        response = run_sync(fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", options))
        if not response.ok:
            return False
        result = _plain(run_sync(response.json()))
        action = result.get("action") if isinstance(result, dict) else None
        is_cloudflare_test_key = secret == "1x0000000000000000000000000000000AA"
        return (
            isinstance(result, dict)
            and result.get("success") is True
            and (action == expected_action or (is_cloudflare_test_key and action is None))
        )
    except Exception:
        app.logger.exception("Turnstile verification failed")
        return False


def begin_session(user: UserRecord):
    session.clear()
    session.sid = secrets.token_urlsafe(32)
    session.new = True
    login_user(user, remember=False, fresh=True)
    session.permanent = True
    session["user_id"] = user.id
    session["username"] = user.username
    session["_csrf_token"] = secrets.token_urlsafe(32)


def render_auth(template, error=None, status=200):
    return render_template(template, error=error), status


@app.get("/")
def home():
    if current_user.is_authenticated:
        return render_template("welcome.html", returning_user=current_user)
    return render_template("welcome.html")


@app.route("/signup", methods=["GET", "POST"])
def signup():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    if request.method == "GET":
        return render_auth("signup.html")

    if not verify_turnstile(request.form.get("cf-turnstile-response"), "signup"):
        return render_auth("signup.html", "تعذر التحقق الأمني. تأكد من إعداد Turnstile وحاول مرة أخرى.", 400)

    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    confirmation = request.form.get("confirm_password") or ""

    if not 3 <= len(username) <= 80:
        return render_auth("signup.html", "اسم المستخدم لازم يكون بين 3 و80 حرفاً.", 400)
    reserved = {
        item.strip().casefold()
        for item in str(getattr(_env(), "ADMIN_USERNAMES", "gatapro901")).split(",")
        if item.strip()
    }
    if username.casefold() in reserved:
        return render_auth("signup.html", "اسم المستخدم محفوظ للإدارة.", 409)
    if not 12 <= len(password) <= 128:
        return render_auth("signup.html", "كلمة المرور لازم تكون بين 12 و128 حرفاً.", 400)
    if password != confirmation:
        return render_auth("signup.html", "كلمتا المرور غير متطابقتين.", 400)

    db = _store()
    if db.get_user_by_username(username):
        return render_auth("signup.html", "اسم المستخدم غير متاح.", 409)
    try:
        user = db.create_user(username, generate_password_hash(password))
        if not user:
            raise RuntimeError("D1 did not return the created user")
    except Exception:
        app.logger.exception("Account creation failed")
        return render_auth("signup.html", "تعذر إنشاء الحساب الآن. حاول مرة أخرى.", 500)

    begin_session(user)
    return redirect(url_for("dashboard"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    if request.method == "GET":
        return render_auth("login.html")

    if not verify_turnstile(request.form.get("cf-turnstile-response"), "login"):
        return render_auth("login.html", "تعذر التحقق الأمني. تأكد من إعداد Turnstile وحاول مرة أخرى.", 400)

    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    user = _store().get_user_by_username(username)
    valid = False

    if user and password:
        if user.password.startswith(("pbkdf2:", "scrypt:", "sha256$")):
            try:
                valid = check_password_hash(user.password, password)
            except (TypeError, ValueError):
                valid = False
        else:
            valid = hmac.compare_digest(user.password, password)
            if valid:
                _store().update_user(user.id, password=generate_password_hash(password))
                user.password = generate_password_hash(password)

    if not valid or not user or user.is_blocked:
        return render_auth("login.html", "اسم المستخدم أو كلمة المرور غير صحيحة.", 401)

    begin_session(user)
    return redirect(url_for("dashboard"))


@app.context_processor
def inject_unread_message_count():
    if not current_user.is_authenticated:
        return {"unread_messages_count": 0}
    row = _store().first(
        "SELECT COUNT(*) AS total FROM message WHERE receiver_id = ? AND is_read = 0",
        current_user.id,
    )
    return {"unread_messages_count": int(row.get("total", 0)) if row else 0}


@app.get("/dashboard")
@login_required
def dashboard():
    db = _store()
    pending_rows = db.all(
        """SELECT f.id, u.username
           FROM friend AS f
           JOIN user AS u ON u.id = f.user_id
           WHERE f.friend_id = ? AND f.status = 'pending'
           ORDER BY f.id DESC""",
        current_user.id,
    )
    pending_requests = [
        SimpleNamespace(id=int(row["id"]), username=str(row["username"]))
        for row in pending_rows
    ]
    notification_rows = db.all(
        """SELECT id, user_id, message, is_read
           FROM notification
           WHERE user_id = ? AND is_read = 0
           ORDER BY id DESC""",
        current_user.id,
    )
    notifications = [
        SimpleNamespace(
            id=int(row["id"]),
            user_id=int(row["user_id"]),
            message=str(row["message"]),
            is_read=bool(row["is_read"]),
        )
        for row in notification_rows
    ]
    if notification_rows:
        db.run("UPDATE notification SET is_read = 1 WHERE user_id = ? AND is_read = 0", current_user.id)
    return render_template(
        "dashboard.html",
        user=current_user,
        requests=pending_requests,
        notifications=notifications,
    )


@app.post("/logout")
@login_required
def logout():
    logout_user()
    session.clear()
    return redirect(url_for("home"))


@app.get("/health")
def health():
    try:
        db = _store()
        database_health = db.health()
        session_table = db.first(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='app_session' LIMIT 1"
        )
        ready = database_health["d1"] and database_health["schema_tables"] == 4 and bool(session_table)
        return {
            "status": "ok" if ready else "degraded",
            "runtime": "python-workers",
            "flask": True,
            "d1": database_health["d1"],
            "d1_schema_ready": database_health["schema_tables"] == 4,
            "schema_tables": database_health["schema_tables"],
            "sessions_table": bool(session_table),
            "repository_adapter": True,
        }, 200 if ready else 503
    except Exception:
        app.logger.exception("Health check failed")
        return {"status": "error", "d1": False}, 500


Default = wsgi.entrypoint(app)
