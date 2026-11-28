import ipaddress, json, logging, os, re, secrets, struct, sys, uuid
from datetime import datetime, timezone
from functools import wraps

import pyodbc
from azure.identity import DefaultAzureCredential
from flask import Flask, abort, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ["SECRET_KEY"],
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=16 * 1024,          # reject bodies larger than 16 KB
)

# ---------- structured JSON logging to stdout ----------
class JsonFormatter(logging.Formatter):
    def format(self, record):
        data = {"ts": datetime.now(timezone.utc).isoformat(), "level": record.levelname}
        data.update(getattr(record, "fields", {}))
        return json.dumps(data)

_h = logging.StreamHandler(sys.stdout)
_h.setFormatter(JsonFormatter())
log = logging.getLogger("websec")
log.setLevel(logging.INFO)
log.addHandler(_h)
log.propagate = False

def audit(event, **extra):
    log.info(event, extra={"fields": {
        "event": event, "client_ip": g.get("client_ip"), "method": request.method,
        "path": request.path, "correlation_id": g.get("cid"),
        "appgw_trace_id": g.get("trace_id"), **extra}})

log.info("startup", extra={"fields": {"event": "startup", "odbc_drivers": pyodbc.drivers()}})

# ---------- real client IP behind Application Gateway ----------
def get_client_ip():
    # The gateway appends "client_ip:port" to X-Forwarded-For. We trust only the
    # LAST entry (added by our own gateway). This is safe only because the app
    # can be reached solely through the gateway (Part 9 and Part 13).
    xff = request.headers.get("X-Forwarded-For", "")
    if xff:
        last = xff.split(",")[-1].strip()
        if last.count(":") == 1:
            last = last.split(":")[0]
        try:
            return str(ipaddress.ip_address(last))
        except ValueError:
            pass
    return request.remote_addr

@app.before_request
def start():
    g.cid = uuid.uuid4().hex
    g.trace_id = request.headers.get("X-AppGW-Trace-Id", "")
    g.client_ip = get_client_ip()

@app.after_request
def finish(resp):
    resp.headers["X-Correlation-ID"] = g.get("cid", "")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'"
    resp.headers["Strict-Transport-Security"] = "max-age=31536000"
    if request.path != "/healthz":
        audit("http_request", status=resp.status_code)
    return resp

# ---------- database: managed identity, parameterised queries only ----------
_cred = DefaultAzureCredential()

def get_db():
    tok = _cred.get_token("https://database.windows.net/.default").token.encode("utf-16-le")
    tok_struct = struct.pack(f"<I{len(tok)}s", len(tok), tok)
    conn_str = (
        "Driver={ODBC Driver 18 for SQL Server};"
        f"Server=tcp:{os.environ['SQL_SERVER']},1433;Database={os.environ['SQL_DB']};"
        "Encrypt=yes;TrustServerCertificate=no;Connection Timeout=30;"
    )
    return pyodbc.connect(conn_str, attrs_before={1256: tok_struct})

def db_query(sql, params=(), fetch=True):
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute(sql, params)
        if fetch:
            return cur.fetchall()
        conn.commit()
    finally:
        conn.close()

# ---------- validation, CSRF and login helpers ----------
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,190}\.[A-Za-z]{2,24}$")
SUSPICIOUS_RE = re.compile(
    r"(<\s*/?\s*script|javascript\s*:|on\w+\s*=|union\s+select|'\s*or\s+'?\d|--|;\s*drop\s|xp_cmdshell)", re.I)
DUMMY_HASH = generate_password_hash("not-a-real-password")

def suspicious(field, value):
    if SUSPICIOUS_RE.search(value or ""):
        audit("suspicious_input", field=field, length=len(value))   # never log the value
        return True
    return False

def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]
app.jinja_env.globals["csrf_token"] = csrf_token

def check_csrf():
    if not secrets.compare_digest(request.form.get("csrf_token", ""), session.get("csrf", "")):
        audit("csrf_failed")
        abort(400)

def login_required(f):
    @wraps(f)
    def wrapper(*a, **k):
        if "uid" not in session:
            return redirect(url_for("login"))
        return f(*a, **k)
    return wrapper

# ---------- pages ----------
@app.get("/")
def index():
    return render_template("index.html")

@app.get("/healthz")
def healthz():
    return "ok", 200

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template("register.html")
    check_csrf()
    email = request.form.get("email", "").strip().lower()
    pw = request.form.get("password", "")
    if suspicious("email", email):
        return render_template("register.html", error="Invalid input."), 400
    if not EMAIL_RE.match(email) or not (12 <= len(pw) <= 128):
        audit("invalid_form", form="register")
        return render_template("register.html", error="Enter a valid email and a 12-128 character password."), 400
    try:
        db_query("INSERT INTO dbo.Users (Email, PasswordHash) VALUES (?, ?)",
                 (email, generate_password_hash(pw)), fetch=False)
    except pyodbc.IntegrityError:
        audit("register_duplicate")
        return render_template("register.html", error="Could not create the account."), 400
    audit("register_success")
    return redirect(url_for("login"))

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")
    check_csrf()
    email = request.form.get("email", "").strip().lower()
    pw = request.form.get("password", "")
    if suspicious("email", email):
        return render_template("login.html", error="Invalid input."), 400
    if not EMAIL_RE.match(email) or not (1 <= len(pw) <= 128):
        audit("invalid_form", form="login")
        return render_template("login.html", error="Please enter a valid email and password."), 400
    rows = db_query("SELECT Id, PasswordHash, Role FROM dbo.Users WHERE Email = ?", (email,))
    if not rows:
        check_password_hash(DUMMY_HASH, pw)          # keeps response time similar
        audit("login_invalid_username", attempted_user=email)
        return render_template("login.html", error="Invalid email or password."), 401
    uid, pwhash, role = rows[0]
    if not check_password_hash(pwhash, pw):
        audit("login_failed", attempted_user=email, user_id=uid)
        return render_template("login.html", error="Invalid email or password."), 401
    session.clear()
    session.update(uid=uid, email=email, role=role)
    audit("login_success", user_id=uid)
    return redirect(url_for("dashboard"))

@app.post("/logout")
@login_required
def logout():
    check_csrf()
    audit("logout", user_id=session.get("uid"))
    session.clear()
    return redirect(url_for("index"))

@app.get("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", email=session.get("email"))

@app.route("/contact", methods=["GET", "POST"])
def contact():
    if request.method == "GET":
        return render_template("contact.html")
    check_csrf()
    subject = request.form.get("subject", "").strip()
    message = request.form.get("message", "").strip()
    if suspicious("subject", subject) or suspicious("message", message):
        return render_template("contact.html", error="Invalid input."), 400
    if not (1 <= len(subject) <= 100 and 1 <= len(message) <= 1000):
        audit("invalid_form", form="contact")
        return render_template("contact.html", error="Subject (1-100) and message (1-1000) are required."), 400
    db_query("INSERT INTO dbo.Feedback (UserEmail, Subject, Message) VALUES (?, ?, ?)",
             (session.get("email"), subject, message), fetch=False)
    audit("contact_submitted", subject_len=len(subject), message_len=len(message))
    return render_template("contact.html", ok=True)

@app.get("/search")
def search():
    q = request.args.get("q", "").strip()
    if len(q) > 100:
        audit("invalid_form", form="search")
        return render_template("search.html", q="", results=[], error="Search term too long."), 400
    if suspicious("q", q):
        return render_template("search.html", q="", results=[], error="Invalid characters in search."), 400
    results = []
    if q:
        like = "%" + q.replace("[", "[[]").replace("%", "[%]").replace("_", "[_]") + "%"
        results = db_query("SELECT TOP 20 Subject, CreatedUtc FROM dbo.Feedback "
                           "WHERE Subject LIKE ? ORDER BY CreatedUtc DESC", (like,))
    audit("search", query=q[:100], result_count=len(results))
    return render_template("search.html", q=q, results=results)

@app.get("/records")
@login_required
def records():
    rows = db_query("SELECT TOP 50 Subject, Message, UserEmail, CreatedUtc "
                    "FROM dbo.Feedback ORDER BY CreatedUtc DESC")
    return render_template("records.html", rows=rows)

def handle(e):
    code = getattr(e, "code", 500)
    if code == 500:
        audit("server_error", error=type(getattr(e, "original_exception", e)).__name__)
    return render_template("error.html", code=code), code
for _c in (400, 404, 413, 500):
    app.register_error_handler(_c, handle)