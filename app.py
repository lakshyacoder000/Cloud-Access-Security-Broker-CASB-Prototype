"""
CASB Prototype - Cloud Access Security Broker (Capstone Project)
-----------------------------------------------------------------
Ye ek simulated cloud storage hai jiske beech me CASB baitha hai.
Har request pehle CASB se guzarti hai: Access Control -> DLP scan ->
Threat detection -> Policy decision (ALLOW / BLOCK) -> Audit log.

Run:  python app.py   ->  http://127.0.0.1:5000
"""
import re
import time
import uuid
from datetime import datetime
from functools import wraps
from dlp_integration import install_dlp
from flask import send_file
from io import BytesIO

from flask import Flask, jsonify, render_template, request, session
from ai_integration import install_ai, record_event

app = Flask(__name__)
app.secret_key = "casb-capstone-demo-key"  # prototype only

# ----------------------------------------------------------------------------
# 1. DATA STORES (in-memory; restart par reset ho jayenge)
# ----------------------------------------------------------------------------
# NOTE: prototype me plain passwords. Real system me hamesha hash (bcrypt) use hota hai.
USERS = {
    "admin":  {"password": "Admin@123",   "role": "admin"},
    "alice":  {"password": "Alice@2024!", "role": "employee"},
    "bob":    {"password": "bob123",      "role": "employee"},   # weak password (demo)
    "vendor": {"password": "Vendor@789",  "role": "external"},   # external contractor
}

FILES = {}       # file_id -> dict
LOGS = []        # audit trail
ALERTS = []      # security alerts
FAILED = {}      # username -> [timestamps]
LOCKED = {}      # username -> locked_until (epoch)
DOWNLOADS = {}   # username -> [timestamps]

BRUTE_FORCE_LIMIT = 3       # failed logins ...
BRUTE_FORCE_WINDOW = 60     # ... in 60 sec => lock
LOCK_SECONDS = 60
DOWNLOAD_LIMIT = 5          # downloads ...
DOWNLOAD_WINDOW = 60        # ... in 60 sec => block (data exfiltration)

# ----------------------------------------------------------------------------
# 2. DLP (Data Loss Prevention) - sensitive data patterns
# ----------------------------------------------------------------------------
DLP_PATTERNS = {
    "Credit Card":      (r"\b(?:\d[ -]?){13,16}\b", "high"),
    "Aadhaar Number":   (r"\b\d{4}\s\d{4}\s\d{4}\b", "high"),
    "PAN Number":       (r"\b[A-Z]{5}\d{4}[A-Z]\b", "high"),
    "Password/API Key": (r"(?i)\b(api[_-]?key|password|passwd|secret|token)\s*[:=]\s*\S+", "high"),
    "Phone Number":     (r"\b[6-9]\d{9}\b", "medium"),
    "Email Address":    (r"\b[\w.+-]+@[\w-]+\.[\w.]+\b", "low"),
}
EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
BLOCKED_EXT = (".exe", ".bat", ".scr", ".js", ".vbs", ".ps1")


def dlp_scan(content):
    """Return list of {type, count, severity} found in text."""
    found = []
    for name, (pattern, sev) in DLP_PATTERNS.items():
        hits = re.findall(pattern, content)
        if hits:
            found.append({"type": name, "count": len(hits), "severity": sev})
    return found


def is_sensitive(findings):
    return any(f["severity"] in ("high", "medium") for f in findings)


def is_malware(name, content):
    return "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in content or name.lower().endswith(BLOCKED_EXT)


def weak_password(pw):
    return len(pw) < 8 or not re.search(r"[A-Z]", pw) or not re.search(r"\d", pw) or not re.search(r"\W", pw)


# ----------------------------------------------------------------------------
# 3. LOGGING + ALERTS
# ----------------------------------------------------------------------------
def now():
    return datetime.now().strftime("%H:%M:%S")


def log(user, action, target, result, detail=""):
    LOGS.insert(0, {
        "time": now(),
        "user": user,
        "action": action,
        "target": target,
        "result": result,
        "detail": detail
    })

    del LOGS[300:]

    # AI behavioral monitoring
    if user in USERS:
        record_event(user, action, result)


def alert(severity, user, message):
    ALERTS.insert(0, {
        "time": now(),
        "severity": severity,
        "user": user,
        "message": message
    })

    del ALERTS[100:]



# ----------------------------------------------------------------------------
# 4. ACCESS CONTROL helpers
# ----------------------------------------------------------------------------
def current_user():
    return session.get("user")


def login_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if not current_user():
            return jsonify(error="Login required"), 401
        return fn(*a, **kw)
    return wrapper


def admin_required(fn):
    @wraps(fn)
    @login_required
    def wrapper(*a, **kw):
        if USERS[current_user()]["role"] != "admin":
            log(current_user(), "ADMIN_API", request.path, "BLOCKED", "Non-admin access attempt")
            return jsonify(error="Admin only"), 403
        return fn(*a, **kw)
    return wrapper


def can_view(user, f):
    role = USERS[user]["role"]
    return (role == "admin" or f["owner"] == user or user in f["shared_with"]
            or f["visibility"] == "public")


def file_view(f):
    return {k: f[k] for k in ("id", "name", "owner", "visibility", "shared_with",
                              "label", "findings", "created")}


def add_file(owner, name, content, visibility):
    fid = uuid.uuid4().hex[:8]
    findings = dlp_scan(content)
    FILES[fid] = {"id": fid, "name": name, "owner": owner, "content": content,
                  "visibility": visibility, "shared_with": [], "findings": findings,
                  "label": "Confidential" if is_sensitive(findings) else "Normal",
                  "created": now()}
    return FILES[fid]


# ----------------------------------------------------------------------------
# 5. ROUTES
# ----------------------------------------------------------------------------
@app.route("/")
def index():
    return render_template("index.html")


@app.post("/api/login")
def login():
    d = request.get_json(force=True)
    u, pw = d.get("username", ""), d.get("password", "")
    t = time.time()

    if LOCKED.get(u, 0) > t:
        log(u, "LOGIN", "-", "BLOCKED", "Account locked (brute force)")
        return jsonify(error=f"Account locked for {int(LOCKED[u] - t)}s"), 423

    if u in USERS and USERS[u]["password"] == pw:
        session["user"] = u
        FAILED.pop(u, None)
        log(u, "LOGIN", "-", "ALLOWED")
        if weak_password(pw):
            alert("low", u, f"{u} weak password use kar raha hai - password reset recommended")
        return jsonify(user=u, role=USERS[u]["role"])

    # failed login -> brute force detection
    FAILED.setdefault(u, [])
    FAILED[u] = [x for x in FAILED[u] if t - x < BRUTE_FORCE_WINDOW] + [t]
    log(u or "?", "LOGIN", "-", "DENIED", f"Wrong password ({len(FAILED[u])})")
    if len(FAILED[u]) >= BRUTE_FORCE_LIMIT:
        LOCKED[u] = t + LOCK_SECONDS
        FAILED.pop(u)
        alert("high", u, f"Brute-force attack detected on '{u}' - account locked {LOCK_SECONDS}s")
    return jsonify(error="Invalid credentials"), 401


@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify(ok=True)


@app.get("/api/me")
def me():
    u = current_user()
    return jsonify(user=u, role=USERS[u]["role"] if u else None)


@app.get("/api/files")
@login_required
def list_files():
    u = current_user()
    return jsonify([file_view(f) for f in FILES.values() if can_view(u, f)])


@app.post("/api/files")
@login_required
def upload():
    u = current_user()
    d = request.get_json(force=True)
    name = d.get("name", "untitled.txt").strip() or "untitled.txt"
    content, vis = d.get("content", ""), d.get("visibility", "private")

    if USERS[u]["role"] == "external":
        log(u, "UPLOAD", name, "BLOCKED", "External users cannot upload")
        return jsonify(error="Policy: external users cannot upload"), 403

    if is_malware(name, content):
        log(u, "UPLOAD", name, "BLOCKED", "Malware signature / dangerous extension")
        alert("high", u, f"Malware upload blocked: {name}")
        return jsonify(error="BLOCKED: malware detected"), 403

    findings = dlp_scan(content)
    if is_sensitive(findings) and vis == "public":
        types = ", ".join(f["type"] for f in findings)
        log(u, "UPLOAD", name, "BLOCKED", f"Sensitive data + public link ({types})")
        alert("high", u, f"Data leak prevented: {name} has {types} and was set to public")
        return jsonify(error=f"BLOCKED: file contains {types}. Public sharing not allowed."), 403

    f = add_file(u, name, content, vis)
    if f["label"] == "Confidential":
        alert("medium", u, f"Sensitive data uploaded: {name} labeled Confidential")
    log(u, "UPLOAD", name, "ALLOWED", f"Label: {f['label']}")
    return jsonify(file_view(f))


@app.post("/api/files/<fid>/share")
@login_required
def share(fid):
    u = current_user()
    f = FILES.get(fid)
    if not f:
        return jsonify(error="Not found"), 404
    if f["owner"] != u and USERS[u]["role"] != "admin":
        log(u, "SHARE", f["name"], "BLOCKED", "Not the owner")
        return jsonify(error="Only the owner can share"), 403

    target = request.get_json(force=True).get("with", "")
    sensitive = f["label"] == "Confidential"

    if target == "public":
        if sensitive:
            log(u, "SHARE", f["name"], "BLOCKED", "Public link on Confidential file")
            alert("high", u, f"Public link blocked for confidential file {f['name']}")
            return jsonify(error="BLOCKED: confidential file cannot have a public link"), 403
        f["visibility"] = "public"
        log(u, "SHARE", f["name"], "ALLOWED", "Public link created")
        alert("low", u, f"Public link created for {f['name']}")
        return jsonify(file_view(f))

    if target not in USERS:
        return jsonify(error="User not found"), 404
    if sensitive and USERS[target]["role"] == "external":
        log(u, "SHARE", f["name"], "BLOCKED", f"Confidential -> external user {target}")
        alert("high", u, f"Blocked sharing {f['name']} with external user {target}")
        return jsonify(error="BLOCKED: confidential file cannot be shared externally"), 403

    f["shared_with"].append(target)
    log(u, "SHARE", f["name"], "ALLOWED", f"Shared with {target}")
    return jsonify(file_view(f))


@app.get("/api/files/<fid>/download")
@login_required
def download(fid):
    u = current_user()
    f = FILES.get(fid)
    if not f:
        return jsonify(error="Not found"), 404
    if not can_view(u, f):
        log(u, "DOWNLOAD", f["name"], "BLOCKED", "No permission")
        return jsonify(error="Access denied"), 403

    t = time.time()
    DOWNLOADS[u] = [x for x in DOWNLOADS.get(u, []) if t - x < DOWNLOAD_WINDOW] + [t]
    if len(DOWNLOADS[u]) > DOWNLOAD_LIMIT:
        log(u, "DOWNLOAD", f["name"], "BLOCKED", "Mass download (possible exfiltration)")
        alert("high", u, f"Mass download detected from {u} - download blocked")
        return jsonify(error="BLOCKED: unusual download volume"), 429

    if f["label"] == "Confidential" and USERS[u]["role"] == "external":
        alert("medium", u, f"External user {u} downloaded confidential file {f['name']}")
    log(u, "DOWNLOAD", f["name"], "ALLOWED")
    if "raw_bytes" in f and request.args.get("raw") == "1":
        response = send_file(
            BytesIO(f["raw_bytes"]),
            as_attachment=True,
            download_name=f["name"],
            mimetype="application/octet-stream",
        )

        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"

        return response

    return jsonify(
        name=f["name"],
        content=f["content"]
    )


# ----------------------------- ADMIN: posture / compliance -------------------
@app.get("/api/scan")
@admin_required
def scan():
    """Cloud posture scan: misconfigurations dhoondta hai."""
    issues = []
    for f in FILES.values():
        if f["visibility"] == "public" and f["label"] == "Confidential":
            issues.append({"severity": "critical", "file_id": f["id"], "file": f["name"],
                           "issue": "Confidential data publicly accessible (misconfiguration)"})
        elif f["visibility"] == "public":
            issues.append({"severity": "medium", "file_id": f["id"], "file": f["name"],
                           "issue": "File has 'Anyone with link' access"})
        for s in f["shared_with"]:
            if f["label"] == "Confidential" and USERS[s]["role"] == "external":
                issues.append({"severity": "high", "file_id": f["id"], "file": f["name"],
                               "issue": f"Confidential file shared with external user {s}"})
    for name, usr in USERS.items():
        if weak_password(usr["password"]):
            issues.append({"severity": "medium", "file_id": None, "file": f"user:{name}",
                           "issue": "Weak password policy violation"})
    log(current_user(), "POSTURE_SCAN", "-", "ALLOWED", f"{len(issues)} issues")
    return jsonify(issues)


@app.post("/api/remediate/<fid>")
@admin_required
def remediate(fid):
    f = FILES.get(fid)
    if not f:
        return jsonify(error="Not found"), 404
    f["visibility"] = "private"
    f["shared_with"] = [s for s in f["shared_with"] if USERS[s]["role"] != "external"
                        or f["label"] != "Confidential"]
    log(current_user(), "REMEDIATE", f["name"], "ALLOWED", "Set to private")
    return jsonify(file_view(f))


@app.get("/api/dashboard")
@admin_required
def dashboard():
    allowed = sum(1 for l in LOGS if l["result"] == "ALLOWED")
    blocked = sum(1 for l in LOGS if l["result"] in ("BLOCKED", "DENIED"))
    high = sum(1 for a in ALERTS if a["severity"] == "high")
    conf = sum(1 for f in FILES.values() if f["label"] == "Confidential")
    public = sum(1 for f in FILES.values() if f["visibility"] == "public")
    checks = [
        ("Sensitive data not publicly exposed",
         not any(f["visibility"] == "public" and f["label"] == "Confidential" for f in FILES.values())),
        ("No confidential files shared externally",
         not any(f["label"] == "Confidential" and USERS[s]["role"] == "external"
                 for f in FILES.values() for s in f["shared_with"])),
        ("All users have strong passwords", not any(weak_password(u["password"]) for u in USERS.values())),
        ("Audit logging enabled", True),
        ("No unresolved high-severity alerts", high == 0),
    ]
    passed = sum(1 for _, ok in checks if ok)
    return jsonify(allowed=allowed, blocked=blocked, alerts=ALERTS[:30], logs=LOGS[:60],
                   files=len(FILES), confidential=conf, public=public,
                   compliance={"score": int(100 * passed / len(checks)),
                               "checks": [{"name": n, "pass": ok} for n, ok in checks]})


@app.post("/api/reset")
@admin_required
def reset():
    seed()
    return jsonify(ok=True)


# ----------------------------------------------------------------------------
# 6. SEED DATA (project description wala example: public folder me customer records)
# ----------------------------------------------------------------------------
def seed():
    FILES.clear(); LOGS.clear(); ALERTS.clear()
    FAILED.clear(); LOCKED.clear(); DOWNLOADS.clear()
    add_file("alice", "customers.csv",
             "name,card,phone\nRahul,4111 1111 1111 1111,9876543210\nPriya,5500 0000 0000 0004,9123456780",
             "public")  # <-- admin ki galti: public set ho gaya (misconfiguration)
    add_file("alice", "meeting_notes.txt", "Sprint planning on Monday. Demo on Friday.", "private")
    add_file("bob", "report.txt", "Quarterly report - draft. No sensitive data here.", "private")
    log("system", "SEED", "-", "ALLOWED", "Demo data loaded")



# CLOUDSHIELD_MILESTONE4
from incident_integration import install_incidents
incident_store = install_incidents(app=app,current_user=current_user,admin_required=admin_required,log=log)
_original_alert = alert
def alert(severity, user, message):
    result = _original_alert(severity,user,message)
    try:
        incident_store.create(severity,user,message)
    except Exception:
        app.logger.exception("Incident persistence failed")
    return result
# END_CLOUDSHIELD_MILESTONE4

seed()

install_ai(
    app=app,
    users=USERS,
    locked=LOCKED,
    current_user=current_user,
    admin_required=admin_required,
    log=log,
    alert=alert,
)

install_dlp(
    app=app,
    users=USERS,
    files=FILES,
    locked=LOCKED,
    current_user=current_user,
    login_required=login_required,
    can_view=can_view,
    add_file=add_file,
    file_view=file_view,
    dlp_scan=dlp_scan,
    is_sensitive=is_sensitive,
    is_malware=is_malware,
    log=log,
    alert=alert,
)

# CLOUDSHIELD_MILESTONE5
from ml_engine import detector as _report_detector
from report_integration import install_reports
install_reports(app, admin_required, current_user, log, FILES, LOGS, ALERTS,
                incident_store, _report_detector.evaluate, dashboard, scan)
# END_CLOUDSHIELD_MILESTONE5

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5001,
        debug=False
    )