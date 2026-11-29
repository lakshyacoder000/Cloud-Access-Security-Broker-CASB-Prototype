"""Local-demo security controls; no external services."""
import os, re, secrets, time, stat, hmac, zipfile
from datetime import timedelta
from pathlib import Path
from threading import RLock
from flask import request, session, jsonify, g
from werkzeug.security import check_password_hash
from werkzeug.exceptions import RequestEntityTooLarge

MAX_BODY = 5*1024*1024 + 65536
MAX_TEXT = 1024*1024
SAFE_NAME = re.compile(r'[A-Za-z0-9_][A-Za-z0-9 ._-]{0,149}\Z')

def valid_name(name):
    return isinstance(name,str) and bool(SAFE_NAME.fullmatch(name)) and not name.endswith(('.', ' ')) and '..' not in name

def verify_password(record, candidate):
    return isinstance(candidate,str) and len(candidate)<=256 and check_password_hash(record['password_hash'], candidate)

def secret_key(root):
    value=os.environ.get('CLOUDSHIELD_SECRET_KEY')
    if value:
        if len(value)<32: raise RuntimeError('CLOUDSHIELD_SECRET_KEY must contain at least 32 characters')
        return value
    directory=Path(root)/'data'; directory.mkdir(exist_ok=True)
    path=directory/'.cloudshield_secret'
    try:
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'w') as f: f.write(secrets.token_hex(32))
    except FileExistsError: pass
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd) as f:
        info=os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077: raise RuntimeError('Secret file must be a private regular file (chmod 600)')
        value=f.read().strip()
    if len(value)<32: raise RuntimeError('Invalid local secret file')
    return value

def inspect_docx_container(stream):
    try:
        with zipfile.ZipFile(stream) as archive:
            entries=archive.infolist()
            if len(entries)>2000 or sum(x.file_size for x in entries)>30*1024*1024: return False
            if any(x.flag_bits & 1 or x.file_size>15*1024*1024 for x in entries): return False
            if any(x.filename.startswith('/') or '..' in x.filename.split('/') or '\\' in x.filename for x in entries): return False
            return 'word/document.xml' in archive.namelist() and '[Content_Types].xml' in archive.namelist()
    except (OSError,ValueError,zipfile.BadZipFile): return False
    finally: stream.seek(0)

def install_security(app, users, locked, audit=None):
    app.secret_key=secret_key(app.root_path)
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Strict',
        SESSION_COOKIE_SECURE=os.environ.get('CLOUDSHIELD_HTTPS')=='1',
        SESSION_COOKIE_NAME='cloudshield_session', PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
        SESSION_REFRESH_EACH_REQUEST=False, MAX_CONTENT_LENGTH=MAX_BODY,
        MAX_FORM_MEMORY_SIZE=512*1024, MAX_FORM_PARTS=16,
        TRUSTED_HOSTS=['127.0.0.1','localhost','[::1]'])
    sessions={}; guard=RLock()
    def revoke():
        with guard: sessions.pop(session.get('sid'),None)
        session.clear()
    def login(user):
        revoke(); now=time.monotonic(); sid=secrets.token_urlsafe(32)
        with guard:
            for key,(_,start,last) in list(sessions.items()):
                if now-start>=28800 or now-last>=1800: sessions.pop(key,None)
            sessions[sid]=(user,now,now)
        session.update(user=user,sid=sid); session.permanent=True
    def token():
        if '_csrf' not in session: session['_csrf']=secrets.token_urlsafe(32)
        return session['_csrf']
    @app.get('/api/security/csrf')
    def csrf_token(): return jsonify(token=token())
    @app.context_processor
    def security_context():
        return {'cs_nonce':g.get('cs_nonce','')}
    @app.errorhandler(RequestEntityTooLarge)
    def too_large(error): return jsonify(error='Request exceeds size limit'),413
    @app.before_request
    def security_gate():
        g.cs_nonce=secrets.token_urlsafe(24)
        if not re.fullmatch(r'(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?', request.host):
            return jsonify(error='Untrusted host'),400
        if request.content_length is not None and request.content_length>MAX_BODY:
            return jsonify(error='Request exceeds size limit'),413
        if session.get('user'):
            now=time.monotonic(); sid=session.get('sid')
            with guard:
                item=sessions.get(sid)
                if not item or item[0]!=session.get('user') or item[0] not in users or now-item[1]>=28800 or now-item[2]>=1800:
                    revoke()
                else: sessions[sid]=(item[0],item[1],now)
        if request.path.startswith('/api/'):
            origin=request.headers.get('Origin')
            if (origin and origin != request.host_url.rstrip('/')) or request.headers.get('Sec-Fetch-Site') in ('cross-site','same-site'):
                return jsonify(error='Cross-origin request denied'),403
        if request.method not in ('GET','HEAD','OPTIONS'):
            expected=session.get('_csrf'); supplied=request.headers.get('X-CSRF-Token','')
            if not expected or len(supplied)>128 or not supplied.isascii() or not hmac.compare_digest(expected,supplied): return jsonify(error='CSRF validation failed; reload and retry'),403
        user=session.get('user')
        if user and locked.get(user,0)>time.time() and request.path.startswith('/api/') and request.path not in ('/api/login','/api/logout','/api/me','/api/security/csrf'):
            return jsonify(error='Account is locked'),423
        if request.method=='POST' and (request.path in ('/api/login','/api/files') or re.fullmatch(r'/api/files/[^/]+/share',request.path)):
            if not request.is_json: return jsonify(error='JSON object required'),400
            d=request.get_json(silent=True)
            if not isinstance(d,dict): return jsonify(error='JSON object required'),400
            if request.path=='/api/login':
                u,p=d.get('username',''),d.get('password','')
                if not isinstance(u,str) or not isinstance(p,str) or len(u)>64 or len(p)>256: return jsonify(error='Invalid credentials'),400
                if u not in users:
                    if users: verify_password(next(iter(users.values())),p)
                    if audit: audit('?', 'LOGIN', '-', 'DENIED', 'Unknown account')
                    return jsonify(error='Invalid credentials'),401
            elif request.path=='/api/files':
                name=d.get('name','untitled.txt'); content=d.get('content',''); vis=d.get('visibility','private')
                if not valid_name(name) or not isinstance(content,str) or '\x00' in content or not isinstance(vis,str) or vis not in ('private','internal','public'):
                    return jsonify(error='Invalid file name, content or visibility'),400
                if len(content.encode('utf-8',errors='surrogatepass'))>MAX_TEXT: return jsonify(error='Text exceeds 1 MiB'),413
                try: content.encode('utf-8')
                except UnicodeEncodeError: return jsonify(error='Invalid Unicode text'),400
            elif not isinstance(d.get('with',''),str) or len(d.get('with',''))>64:
                return jsonify(error='Invalid sharing target'),400
        if request.method=='POST' and request.path=='/api/dlp/upload' and user and users[user]['role']!='external':
            uploaded=request.files.get('file')
            if uploaded:
                name=uploaded.filename or ''
                if not valid_name(name): return jsonify(error='Invalid document filename'),400
                if name.lower().endswith('.docx') and not inspect_docx_container(uploaded.stream): return jsonify(error='Invalid or oversized DOCX container'),422
    @app.after_request
    def security_headers(response):
        response.headers['X-Content-Type-Options']='nosniff'
        response.headers['X-Frame-Options']='DENY'
        response.headers['Referrer-Policy']='no-referrer'
        response.headers['Permissions-Policy']='camera=(), microphone=(), geolocation=()'
        response.headers['Cross-Origin-Resource-Policy']='same-origin'
        nonce=g.get('cs_nonce','')
        response.headers['Content-Security-Policy']=("default-src 'self'; script-src 'self' 'nonce-"+nonce+"'; script-src-attr 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        if request.path.startswith('/api/') or response.mimetype=='text/html': response.headers['Cache-Control']='no-store, private'
        if app.config['SESSION_COOKIE_SECURE']: response.headers['Strict-Transport-Security']='max-age=31536000'
        return response
    return login,revoke
