import io, os, tempfile, unittest, zipfile
from pathlib import Path
from unittest.mock import patch
from flask import Flask, jsonify, session
from werkzeug.security import generate_password_hash
from security_hardening import install_security, secret_key, valid_name, verify_password, inspect_docx_container

class TestSecurityHardening(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.app=Flask(__name__,root_path=self.tmp.name); self.app.testing=True
        self.users={'admin':{'role':'admin','password_hash':generate_password_hash('demo',method='pbkdf2:sha256:1000')}}
        with patch.dict(os.environ,{'CLOUDSHIELD_SECRET_KEY':'x'*64,'CLOUDSHIELD_HTTPS':'0'}):
            login,logout=install_security(self.app,self.users,{})
        @self.app.post('/api/login')
        def signin(): login('admin'); return jsonify(ok=True)
        @self.app.post('/api/logout')
        def signout(): logout(); return jsonify(ok=True)
        @self.app.post('/api/files')
        def upload(): return jsonify(ok=True)
        @self.app.get('/api/me')
        def me(): return jsonify(user=session.get('user'))
        self.client=self.app.test_client()
    def token(self): return self.client.get('/api/security/csrf').get_json()['token']
    def post(self,path,data=None): return self.client.post(path,json=data if data is not None else {},headers={'X-CSRF-Token':self.token()})
    def test_hash(self):
        self.assertTrue(verify_password(self.users['admin'],'demo')); self.assertFalse(verify_password(self.users['admin'],'wrong'))
    def test_secret_persistence(self):
        with patch.dict(os.environ,{'CLOUDSHIELD_SECRET_KEY':''}):
            a=secret_key(self.tmp.name); self.assertEqual(a,secret_key(self.tmp.name)); self.assertEqual((Path(self.tmp.name)/'data/.cloudshield_secret').stat().st_mode & 0o777,0o600)
    def test_csrf_missing(self): self.assertEqual(self.client.post('/api/login',json={}).status_code,403)
    def test_csrf_invalid(self):
        self.token(); self.assertEqual(self.client.post('/api/login',json={},headers={'X-CSRF-Token':'wrong'}).status_code,403)
    def test_cross_origin(self): self.assertEqual(self.client.get('/api/me',headers={'Origin':'https://example.invalid'}).status_code,403)
    def test_headers(self):
        r=self.client.get('/api/me'); self.assertEqual(r.headers['X-Frame-Options'],'DENY'); self.assertIn("script-src-attr 'none'",r.headers['Content-Security-Policy']); self.assertIn('no-store',r.headers['Cache-Control'])
    def test_cookies(self):
        r=self.client.get('/api/security/csrf'); self.assertIn('HttpOnly',r.headers['Set-Cookie']); self.assertIn('SameSite=Strict',r.headers['Set-Cookie'])
    def test_login_rotation(self):
        old=self.token(); self.assertEqual(self.post('/api/login',{'username':'admin','password':'demo'}).status_code,200); self.assertNotEqual(old,self.token())
    def test_logout(self):
        self.post('/api/login',{'username':'admin','password':'demo'}); self.assertEqual(self.client.get('/api/me').json['user'],'admin'); self.post('/api/logout'); self.assertIsNone(self.client.get('/api/me').json['user'])
    def test_invalid_json(self): self.assertEqual(self.post('/api/files',[]).status_code,400)
    def test_filename_and_visibility(self):
        self.assertFalse(valid_name('../x.txt')); self.assertFalse(valid_name('<img>.txt')); self.assertTrue(valid_name('notes.txt')); self.assertEqual(self.post('/api/files',{'name':'x.txt','visibility':'invalid'}).status_code,400)
    def test_docx_guard(self):
        self.assertFalse(inspect_docx_container(io.BytesIO(b'not zip')))
        b=io.BytesIO()
        with zipfile.ZipFile(b,'w') as z: z.writestr('word/document.xml','x'); z.writestr('[Content_Types].xml','x')
        b.seek(0); self.assertTrue(inspect_docx_container(b)); self.assertEqual(b.tell(),0)
