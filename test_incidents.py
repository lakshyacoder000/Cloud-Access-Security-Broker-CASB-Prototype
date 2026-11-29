import unittest,tempfile
from pathlib import Path
from functools import wraps
from flask import Flask,session,jsonify
from incident_engine import IncidentStore,classify_incident,recommend_response
from incident_integration import install_incidents
class TestIncidentEngine(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);self.db=Path(self.t.name)/"test.db";self.s=IncidentStore(self.db);self.i=self.s.create("high","alice","DLP blocked confidential upload")["id"]
    def test_creation(self): self.assertEqual(self.s.get(self.i)["status"],"OPEN")
    def test_unique(self): self.assertNotEqual(self.i,self.s.create("high","alice","DLP leak")["id"])
    def test_persistence(self): self.assertEqual(IncidentStore(self.db).get(self.i),self.s.get(self.i))
    def test_dlp(self): self.assertEqual(classify_incident("DLP leak"),"Data Loss Prevention")
    def test_auth(self): self.assertEqual(classify_incident("Brute-force login"),"Authentication Attack")
    def test_malware(self): self.assertEqual(classify_incident("EICAR malware"),"Malware Threat")
    def test_recommendation(self): self.assertIn("visibility",recommend_response("Data Loss Prevention"))
    def test_investigate(self): self.assertEqual(self.s.update_status(self.i,"INVESTIGATING","admin")["status"],"INVESTIGATING")
    def test_resolve(self): self.assertEqual(self.s.update_status(self.i,"RESOLVED","admin","Reviewed")["resolved_by"],"admin")
    def test_notes_required(self):
        with self.assertRaises(ValueError): self.s.update_status(self.i,"RESOLVED","admin")
    def test_reopen(self):
        self.s.update_status(self.i,"RESOLVED","admin","Reviewed");self.assertIsNone(self.s.update_status(self.i,"OPEN","admin")["resolved_at"])
    def test_invalid_transition(self):
        with self.assertRaises(ValueError): self.s.update_status(self.i,"OPEN","admin")
    def test_history(self):
        self.s.update_status(self.i,"INVESTIGATING","admin");self.assertEqual(len(self.s.history(self.i)),2)
    def test_note(self):
        self.s.add_note(self.i,"admin","Reviewed");self.assertEqual(self.s.history(self.i)[0]["notes"],"Reviewed")
    def test_filter(self): self.assertEqual(len(self.s.list(severity="high",search="alice")),1)
    def test_summary(self): self.assertEqual(self.s.summary()["urgent"],1)
class TestIncidentAPI(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);app=Flask(__name__);app.config.update(TESTING=True,SECRET_KEY="test-only")
        def guard(f):
            @wraps(f)
            def w(*a,**k):
                if not session.get("user"): return jsonify(error="Login required"),401
                if session.get("role")!="admin": return jsonify(error="Admin only"),403
                return f(*a,**k)
            return w
        s=install_incidents(app,lambda:session.get("user"),guard,lambda *a:None,Path(t.name)/"test.db");self.i=s.create("high","alice","DLP leak")["id"];self.c=app.test_client();self.url=f"/api/incidents/{self.i}/status"
    def login(self,role):
        with self.c.session_transaction() as s:s.update(user=role,role=role)
    def test_guest(self): self.assertEqual(self.c.get("/api/incidents").status_code,401)
    def test_employee(self):
        self.login("employee");self.assertEqual(self.c.get("/api/incidents").status_code,403);self.assertEqual(self.c.post(self.url,json={}).status_code,403)
    def test_admin(self):
        self.login("admin");self.assertEqual(self.c.get("/api/incidents").status_code,200)
    def test_mutation(self):
        self.login("admin");self.assertEqual(self.c.post(self.url,json={"status":"INVESTIGATING"}).status_code,400);self.assertEqual(self.c.post(self.url,json={"status":"INVESTIGATING"},headers={"X-CloudShield-Request":"incident-action"}).status_code,200)
