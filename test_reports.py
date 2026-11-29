import csv
import io
import unittest
import tempfile
from pathlib import Path
from functools import wraps
from flask import Flask, session, jsonify
from incident_engine import IncidentStore
from report_engine import collect, pdf_report, incident_csv, safe
from report_integration import install_reports


def fixture():
    metrics=dict(accuracy=.862,precision=.9918,recall=.73,f1_score=.841,false_positive_rate=.006)
    return dict(dataset='Synthetic behavioral test data',training_samples=3000,test_samples=1000,**{k:metrics for k in ('existing_behavioral_thresholds','isolation_forest','hybrid')})

class TestReports(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.store=IncidentStore(Path(self.tmp.name)/'test.db')
        self.store.create('high','alice','DLP blocked upload')
        self.d=dict(allowed=4,blocked=2,files=1,confidential=1,public=0,compliance=dict(score=80,checks=[{'name':'Audit enabled','pass':True}]))
        self.files={'x':dict(content='PRIVATE_DOCUMENT_BODY',raw_bytes=b'secret',findings=[dict(type='PAN Number',count=2)])}
        self.logs=[dict(time='12:00:00',user='alice',action='UPLOAD',result='BLOCKED',detail='PRIVATE_DOCUMENT_BODY')]
        self.alerts=[{}]
        self.app=Flask(__name__); self.app.secret_key='fixture-only'; self.app.testing=True
        def admin(fn):
            @wraps(fn)
            def wrapper(*a,**kw):
                if not session.get('user'): return jsonify(error='Login required'),401
                if session['user']!='admin': return jsonify(error='Admin only'),403
                return fn(*a,**kw)
            return wrapper
        install_reports(self.app,admin,lambda:session.get('user'),lambda *a:None,self.files,self.logs,self.alerts,self.store,fixture,lambda:jsonify(self.d),lambda:jsonify([]))
        self.client=self.app.test_client()
    def snapshot(self):
        return collect(self.d,list(self.files.values()),self.logs,self.alerts,[],self.store,fixture())
    def login(self,user):
        with self.client.session_transaction() as s: s['user']=user
    def test_live_metadata(self):
        s=self.snapshot(); self.assertEqual(s['findings'],{'PAN Number':2}); self.assertEqual(s['statuses']['OPEN'],1)
        self.d['allowed']=9; self.assertEqual(self.snapshot()['dashboard']['allowed'],9)
    def test_pdf_valid(self):
        from pypdf import PdfReader
        payload=pdf_report(self.snapshot()); reader=PdfReader(io.BytesIO(payload)); text=' '.join(p.extract_text() for p in reader.pages)
        self.assertIn('Security Assessment Report',text); self.assertIn('86.2%',text); self.assertIn('PAN Number',text); self.assertNotIn('PRIVATE_DOCUMENT_BODY',text)
    def test_csv_metadata(self):
        text=incident_csv(self.snapshot()['incidents']).decode('utf-8-sig'); rows=list(csv.DictReader(io.StringIO(text)))
        self.assertEqual(rows[0]['incident_code'],'INC-000001'); self.assertNotIn('message',rows[0]); self.assertNotIn('resolution_notes',rows[0])
    def test_csv_formula_guard(self):
        text=incident_csv([{'username':'=1+1'}]).decode('utf-8-sig'); self.assertIn("'=1+1",text)
    def test_redaction(self):
        self.assertNotIn('4111111111111111',safe('4111111111111111')); self.assertNotIn('abcdef',safe('api_key=abcdef'))
    def test_guest_denied(self):
        for url in ('/report-dashboard','/api/reports/pdf','/api/reports/incidents.csv'): self.assertEqual(self.client.get(url).status_code,401)
    def test_employee_denied(self):
        self.login('alice')
        for url in ('/report-dashboard','/api/reports/pdf','/api/reports/incidents.csv'): self.assertEqual(self.client.get(url).status_code,403)
    def test_admin_pdf(self):
        self.login('admin'); r=self.client.get('/api/reports/pdf'); self.assertEqual(r.status_code,200); self.assertTrue(r.data.startswith(b'%PDF')); self.assertIn('no-store',r.headers['Cache-Control']); self.assertIn('attachment',r.headers['Content-Disposition'])
    def test_admin_csv(self):
        self.login('admin'); r=self.client.get('/api/reports/incidents.csv'); self.assertEqual(r.status_code,200); self.assertIn(b'INC-000001',r.data); self.assertIn('no-store',r.headers['Cache-Control'])
    def test_persistence_unchanged(self):
        before=self.store.summary(); pdf_report(self.snapshot()); incident_csv(self.snapshot()['incidents']); self.assertEqual(before,self.store.summary())
