import sqlite3
from pathlib import Path
from contextlib import contextmanager
from datetime import datetime, timezone
DEFAULT_DB = Path(__file__).resolve().parent / "data/incidents.db"
VALID_SEVERITIES = {"low", "medium", "high", "critical"}
VALID_STATUSES = {"OPEN", "INVESTIGATING", "RESOLVED"}
TRANSITIONS = {"OPEN": {"INVESTIGATING", "RESOLVED"}, "INVESTIGATING": {"OPEN", "RESOLVED"}, "RESOLVED": {"OPEN"}}
def timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
RULES = [
    ("Malware Threat", ("malware", "eicar", "malicious"), "Keep the file blocked and review the originating account."),
    ("Authentication Attack", ("brute-force", "brute force", "failed login", "account locked", "authentication"), "Review failed logins and verify account lockout."),
    ("Data Exfiltration", ("mass download", "mass-download", "download limit", "bulk download"), "Review download frequency and restrict suspicious operations."),
    ("Behavioral Anomaly", ("anomaly", "high risk", "high-risk", "isolation forest", "ai risk"), "Review AI risk indicators and user activity."),
    ("Cloud Misconfiguration", ("posture", "misconfiguration", "publicly exposed"), "Run a posture scan and remove unauthorized exposure."),
    ("Data Loss Prevention", ("dlp", "confidential", "sensitive", "leak", "credential"), "Review file visibility and external sharing restrictions."),
    ("Access Control Violation", ("unauthorized", "permission", "access denied", "sharing"), "Review user permissions and ownership.")]
def classify_incident(message):
    return next((c for c, words, _ in RULES if any(w in message.lower() for w in words)), "Security Policy Event")
def recommend_response(category):
    return next((r for c, _, r in RULES if c == category), "Review audit logs and applicable policies.")
class IncidentStore:
    def __init__(self, db_path=DEFAULT_DB):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as c:
            c.executescript("""CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, severity TEXT NOT NULL, category TEXT NOT NULL, username TEXT NOT NULL, message TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'OPEN', recommendation TEXT NOT NULL, resolution_notes TEXT DEFAULT '', resolved_at TEXT, resolved_by TEXT);
            CREATE TABLE IF NOT EXISTS incident_history(id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id INTEGER NOT NULL REFERENCES incidents(id), created_at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, old_status TEXT, new_status TEXT, notes TEXT DEFAULT '');""")
    @contextmanager
    def connect(self):
        c = sqlite3.connect(self.db_path, timeout=10)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON")
        try:
            with c: yield c
        finally: c.close()
    @staticmethod
    def serialize(row):
        if row is None: return None
        d = dict(row); d["incident_code"] = f"INC-{d['id']:06d}"; return d
    def create(self, severity, username, message):
        severity = str(severity).lower(); severity = severity if severity in VALID_SEVERITIES else "medium"
        message = str(message).strip()[:2000]
        if not message: raise ValueError("Empty message")
        category = classify_incident(message); now = timestamp()
        with self.connect() as c:
            i = c.execute("INSERT INTO incidents(created_at,updated_at,severity,category,username,message,status,recommendation) VALUES(?,?,?,?,?,?,'OPEN',?)", (now,now,severity,category,str(username or "system")[:150],message,recommend_response(category))).lastrowid
            self._history(c,i,"system","CREATED",None,"OPEN","Automatically generated from CASB alert")
        return self.get(i)
    def _history(self,c,i,actor,action,old,new,notes):
        c.execute("INSERT INTO incident_history(incident_id,created_at,actor,action,old_status,new_status,notes) VALUES(?,?,?,?,?,?,?)",(i,timestamp(),actor,action,old,new,notes))
    def get(self,i):
        with self.connect() as c: return self.serialize(c.execute("SELECT * FROM incidents WHERE id=?",(i,)).fetchone())
    def list(self,status=None,severity=None,search=None,limit=300):
        q="SELECT * FROM incidents WHERE 1=1"; args=[]
        if status:
            status=status.upper()
            if status not in VALID_STATUSES: raise ValueError("Invalid status")
            q+=" AND status=?"; args.append(status)
        if severity:
            severity=severity.lower()
            if severity not in VALID_SEVERITIES: raise ValueError("Invalid severity")
            q+=" AND severity=?"; args.append(severity)
        if search:
            q+=" AND (message LIKE ? OR username LIKE ? OR category LIKE ? OR printf('INC-%06d',id) LIKE ?)"; args += ["%"+search[:200]+"%"]*4
        q+=" ORDER BY CASE status WHEN 'OPEN' THEN 1 WHEN 'INVESTIGATING' THEN 2 ELSE 3 END, CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END,id DESC LIMIT ?"; args.append(min(500,max(1,int(limit))))
        with self.connect() as c: return [self.serialize(r) for r in c.execute(q,args)]
    def summary(self):
        with self.connect() as c:
            return dict(c.execute("SELECT count(*) total, coalesce(sum(status='OPEN'),0) open, coalesce(sum(status='INVESTIGATING'),0) investigating, coalesce(sum(status='RESOLVED'),0) resolved, coalesce(sum(severity IN ('high','critical') AND status!='RESOLVED'),0) urgent FROM incidents").fetchone())
    def history(self,i):
        with self.connect() as c: return [dict(r) for r in c.execute("SELECT * FROM incident_history WHERE incident_id=? ORDER BY id DESC",(i,))]
    def update_status(self,incident_id,new_status,actor,notes=""):
        new_status=new_status.upper().strip(); notes=notes.strip()
        if not actor or len(notes)>2000 or (new_status=="RESOLVED" and not notes): raise ValueError("Invalid actor or notes; resolution requires notes")
        with self.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            row=c.execute("SELECT status FROM incidents WHERE id=?",(incident_id,)).fetchone()
            if row is None: raise LookupError("Incident not found")
            old=row["status"]
            if new_status not in TRANSITIONS[old]: raise ValueError("Invalid transition")
            now=timestamp(); resolved=new_status=="RESOLVED"
            c.execute("UPDATE incidents SET status=?,updated_at=?,resolved_at=?,resolved_by=?,resolution_notes=? WHERE id=?",(new_status,now,now if resolved else None,actor if resolved else None,notes if resolved else "",incident_id))
            self._history(c,incident_id,actor,"STATUS_CHANGED",old,new_status,notes)
        return self.get(incident_id)
    def add_note(self,incident_id,actor,notes):
        notes=notes.strip()
        if not actor or not notes or len(notes)>2000: raise ValueError("Invalid note")
        with self.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            row=c.execute("SELECT status FROM incidents WHERE id=?",(incident_id,)).fetchone()
            if row is None: raise LookupError("Incident not found")
            self._history(c,incident_id,actor,"NOTE_ADDED",row["status"],row["status"],notes)
            c.execute("UPDATE incidents SET updated_at=? WHERE id=?",(timestamp(),incident_id))
        return self.get(incident_id)
