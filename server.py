#!/usr/bin/env python3
"""MCP tester for Salesforce-hosted MCP servers (PKCE login, Admin vs Reader).

Local:   python3 server.py                     -> http://127.0.0.1:8765 (sign-ins cached in ~/.sf-pkce)
Public:  PUBLIC=1 HOST=0.0.0.0 python3 server.py
         - every browser gets its own session cookie; nobody shares sign-ins
         - nothing is written to disk; OAuth settings can't be changed from the page
         - tool calls only go to MCP hosts in the config (blocks using the server as a proxy)
"""
import base64, hashlib, json, os, re, secrets, ssl, threading, time, urllib.error, urllib.parse, urllib.request
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
STORE = os.path.expanduser('~/.sf-pkce')
PORT = int(os.environ.get('PORT', '8765'))
HOST = os.environ.get('HOST', '127.0.0.1')
PUBLIC = os.environ.get('PUBLIC', '') == '1' or HOST not in ('127.0.0.1', 'localhost')
CA = '/etc/ssl/cert.pem'
CTX = ssl.create_default_context(cafile=CA) if os.path.exists(CA) else ssl.create_default_context()
SESSION_IDLE = 8 * 3600
FRAME_ANCESTORS = os.environ.get('FRAME_ANCESTORS', '').strip()
MAX_VISITORS = 500


def _load_config():
    """Settings come from config.json (git-ignored) or environment variables. See config.example.json."""
    c = {}
    f = os.path.join(HERE, 'config.json')
    if os.path.exists(f):
        c = json.load(open(f))
    env = os.environ.get
    c['domain'] = (env('SF_DOMAIN') or c.get('domain') or '').rstrip('/')
    c['clientId'] = env('SF_CLIENT_ID') or c.get('clientId') or ''
    c.setdefault('redirect', env('SF_REDIRECT_URI') or 'https://claude.ai/api/mcp/auth_callback')
    c.setdefault('scope', 'mcp_api custom_permissions refresh_token')
    c['servers'] = json.loads(env('MCP_SERVERS')) if env('MCP_SERVERS') else c.get('servers', [])
    c['samples'] = json.loads(env('SAMPLES')) if env('SAMPLES') else c.get('samples', {})
    c.setdefault('readerUsername', env('READER_USERNAME') or '')
    extra = [h.strip() for h in (env('ALLOWED_MCP_HOSTS') or '').split(',') if h.strip()]
    c['allowedHosts'] = sorted({urllib.parse.urlparse(s['url']).hostname for s in c['servers']} | {'api.salesforce.com'} | set(extra))
    return c


CFG = _load_config()
PERSONAS = {
    'admin': {'label': 'Admin', 'desc': 'Read & write permission set', 'hint': CFG.get('adminUsername', '')},
    'reader': {'label': 'Reader', 'desc': 'Read-only permission set', 'hint': CFG['readerUsername']},
}
VISITORS = {}          # visitor id -> {'last': ts, 'admin': {...}, 'reader': {...}}
LOCK = threading.Lock()


def _new_visitor():
    return {'last': time.time(), **{p: {'verifier': None, 'token': None, 'sessions': {}} for p in PERSONAS}}


def visitor(vid):
    with LOCK:
        now = time.time()
        for k in [k for k, v in VISITORS.items() if now - v['last'] > SESSION_IDLE]:
            VISITORS.pop(k, None)
        if vid not in VISITORS:
            if len(VISITORS) >= MAX_VISITORS:
                VISITORS.pop(min(VISITORS, key=lambda k: VISITORS[k]['last']))
            VISITORS[vid] = _new_visitor()
            if not PUBLIC:
                _load(VISITORS[vid])
        VISITORS[vid]['last'] = now
        return VISITORS[vid]


# ---- local-only token cache -------------------------------------------------------------
def _save(p, st):
    if PUBLIC:
        return
    os.makedirs(STORE, exist_ok=True)
    f = os.path.join(STORE, f'ui_{p}.json')
    with open(os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as fh:
        json.dump(st['token'], fh)


def _load(v):
    for p in PERSONAS:
        f = os.path.join(STORE, f'ui_{p}.json')
        if os.path.exists(f):
            try:
                v[p]['token'] = json.load(open(f))
            except Exception:
                pass


def _forget(p):
    f = os.path.join(STORE, f'ui_{p}.json')
    if not PUBLIC and os.path.exists(f):
        os.remove(f)


# ---- helpers ----------------------------------------------------------------------------
def _claims(tok):
    try:
        part = tok.split('.')[1]
        return json.loads(base64.urlsafe_b64decode(part + '=' * (-len(part) % 4)))
    except Exception:
        return {}


def _status(st):
    t = st['token']
    if not t:
        return {'connected': False}
    c = _claims(t.get('access_token', ''))
    issued = int(t.get('issued_at', '0')) / 1000
    exp = c.get('exp') or (issued + int(t.get('expires_in', 0) or 0))
    return {'connected': True, 'userId': t.get('id', '').rsplit('/', 1)[-1], 'scope': t.get('scope'),
            'format': t.get('token_format'), 'expiresIn': int(exp - time.time()) if exp else None,
            'hasRefresh': bool(t.get('refresh_token'))}


def _http(url, data=None, headers=None, method='POST'):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    t0 = time.time()
    try:
        r = urllib.request.urlopen(req, context=CTX, timeout=90)
        return r.status, dict(r.headers), r.read().decode('utf-8', 'replace'), round((time.time() - t0) * 1000)
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode('utf-8', 'replace'), round((time.time() - t0) * 1000)
    except Exception as e:
        return 0, {}, f'{type(e).__name__}: {e}', round((time.time() - t0) * 1000)


def _token_req(form):
    st, _, body, _ = _http(CFG['domain'] + '/services/oauth2/token', urllib.parse.urlencode(form).encode(),
                           {'Content-Type': 'application/x-www-form-urlencoded'})
    try:
        return st, json.loads(body)
    except Exception:
        return st, {'error': 'bad_response', 'error_description': body[:300]}


# ---- OAuth --------------------------------------------------------------------------------
def login_url(p, st):
    v = secrets.token_urlsafe(64)[:96]
    st['verifier'] = v
    ch = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).decode().rstrip('=')
    q = {'response_type': 'code', 'client_id': CFG['clientId'], 'redirect_uri': CFG['redirect'], 'scope': CFG['scope'],
         'code_challenge': ch, 'code_challenge_method': 'S256', 'prompt': 'login'}
    if PERSONAS[p]['hint']:
        q['login_hint'] = PERSONAS[p]['hint']
    return CFG['domain'] + '/services/oauth2/authorize?' + urllib.parse.urlencode(q, quote_via=urllib.parse.quote)


def exchange(p, st, pasted):
    pasted = (pasted or '').strip()
    m = re.search(r'[?&]code=([^&\s]+)', pasted)
    if not m and (not pasted or pasted.lower().startswith('http')):
        return {'ok': False, 'error': 'No code found. Copy the FULL address bar URL - it must contain "?code=..." '
                                      '(e.g. https://claude.ai/api/mcp/auth_callback?code=aPrx...%3D).'}
    code = urllib.parse.unquote(m.group(1) if m else pasted)
    if not st['verifier']:
        return {'ok': False, 'error': 'Click "Get login link" first (no PKCE verifier for this user).'}
    s, d = _token_req({'grant_type': 'authorization_code', 'code': code, 'client_id': CFG['clientId'],
                       'redirect_uri': CFG['redirect'], 'code_verifier': st['verifier']})
    if 'access_token' not in d:
        return {'ok': False, 'error': f"{d.get('error')}: {d.get('error_description')} (HTTP {s})"}
    st.update(token=d, sessions={}, verifier=None)
    _save(p, st)
    return {'ok': True, 'status': _status(st)}


def refresh(p, st):
    t = st['token']
    if not t or not t.get('refresh_token'):
        return False
    s, d = _token_req({'grant_type': 'refresh_token', 'refresh_token': t['refresh_token'], 'client_id': CFG['clientId']})
    if 'access_token' not in d:
        return False
    d.setdefault('refresh_token', t['refresh_token'])
    st.update(token=d, sessions={})
    _save(p, st)
    return True


# ---- MCP ----------------------------------------------------------------------------------
def _parse_mcp(body):
    body = body.strip()
    if body.startswith('{') or body.startswith('['):
        try:
            return json.loads(body)
        except Exception:
            pass
    for d in reversed([ln[5:].strip() for ln in body.splitlines() if ln.startswith('data:')]):
        try:
            return json.loads(d)
        except Exception:
            continue
    return None


def _mcp_post(st, url, payload, sid=None):
    h = {'Authorization': 'Bearer ' + st['token']['access_token'], 'Content-Type': 'application/json',
         'Accept': 'application/json, text/event-stream', 'MCP-Protocol-Version': '2025-06-18'}
    if sid:
        h['mcp-session-id'] = sid
    s, hdrs, body, ms = _http(url, json.dumps(payload).encode(), h)
    return s, {k.lower(): v for k, v in hdrs.items()}.get('mcp-session-id'), body, ms


def rpc(p, st, url, method, params, _retry=True):
    if not st['token']:
        return {'ok': False, 'httpStatus': 0, 'error': f'{PERSONAS[p]["label"]} is not signed in.'}
    sess = st['sessions']
    if url not in sess:
        s, sid, body, ms = _mcp_post(st, url, {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {
            'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 'mcp-tester', 'version': '1.1'}}})
        if s == 401 and _retry and refresh(p, st):
            return rpc(p, st, url, method, params, False)
        if s != 200:
            return {'ok': False, 'httpStatus': s, 'error': 'initialize failed', 'raw': body[:4000], 'ms': ms}
        sess[url] = {'sid': sid, 'server': (_parse_mcp(body) or {}).get('result', {}).get('serverInfo')}
        _mcp_post(st, url, {'jsonrpc': '2.0', 'method': 'notifications/initialized'}, sid)
    srv = sess[url]
    s, _, body, ms = _mcp_post(st, url, {'jsonrpc': '2.0', 'id': secrets.randbelow(10**9), 'method': method,
                                         'params': params or {}}, srv['sid'])
    if s in (401, 404) and _retry:
        sess.pop(url, None)
        if s == 401:
            refresh(p, st)
        return rpc(p, st, url, method, params, False)
    parsed = _parse_mcp(body)
    return {'ok': s == 200 and isinstance(parsed, dict) and 'error' not in parsed, 'httpStatus': s, 'ms': ms,
            'server': srv.get('server'), 'response': parsed, 'raw': None if parsed else body[:4000]}


def url_allowed(url):
    u = urllib.parse.urlparse(url)
    if u.scheme != 'https' or not u.hostname:
        return False
    return (not PUBLIC) or u.hostname in CFG['allowedHosts']


# ---- HTTP ---------------------------------------------------------------------------------
class H(BaseHTTPRequestHandler):
    def log_message(self, fmt, *a):
        pass

    def _vid(self):
        c = SimpleCookie(self.headers.get('Cookie') or '')
        v = c['mcpt'].value if 'mcpt' in c else None
        if v and re.fullmatch(r'[A-Za-z0-9_-]{30,64}', v):
            return v, False
        return secrets.token_urlsafe(32), True

    def _send(self, code, obj, ctype='application/json', cookie=None):
        data = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        if FRAME_ANCESTORS:   # e.g. Hugging Face shows the Space inside huggingface.co
            self.send_header('Content-Security-Policy', f"frame-ancestors 'self' {FRAME_ANCESTORS}")
        else:
            self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Referrer-Policy', 'no-referrer')
        if cookie:
            if FRAME_ANCESTORS:   # cookie must also work inside the embedding page's iframe
                attrs = 'SameSite=None; Secure; Partitioned'
            else:
                attrs = 'SameSite=Lax' + ('; Secure' if self.headers.get('X-Forwarded-Proto') == 'https' else '')
            self.send_header('Set-Cookie', f'mcpt={cookie}; Path=/; HttpOnly; {attrs}; Max-Age={SESSION_IDLE}')
        self.end_headers()
        self.wfile.write(data)

    def _origin_ok(self):
        o = self.headers.get('Origin')
        if not o:
            return True
        allowed = {self.headers.get('Host'), self.headers.get('X-Forwarded-Host'), os.environ.get('SPACE_HOST')}
        return urllib.parse.urlparse(o).netloc in allowed - {None, ''}

    def do_GET(self):
        vid, new = self._vid()
        path = self.path.split('?')[0]
        if path in ('/', '/index.html'):
            return self._send(200, open(os.path.join(HERE, 'public', 'index.html'), 'rb').read(), 'text/html; charset=utf-8',
                              cookie=vid if new else None)
        if path == '/healthz':
            return self._send(200, {'ok': True})
        if path == '/api/state':
            v = visitor(vid)
            return self._send(200, {'public': PUBLIC,
                                    'config': {k: CFG[k] for k in ('domain', 'clientId', 'servers', 'samples')},
                                    'personas': {p: {**PERSONAS[p], **_status(v[p])} for p in PERSONAS}},
                              cookie=vid if new else None)
        self._send(404, {'error': 'not found'})

    def do_POST(self):
        if not self._origin_ok():
            return self._send(403, {'error': 'bad origin'})
        vid, new = self._vid()
        if new:
            return self._send(401, {'error': 'no session - reload the page'}, cookie=vid)
        n = min(int(self.headers.get('Content-Length') or 0), 200_000)
        try:
            b = json.loads(self.rfile.read(n) or b'{}')
        except Exception:
            return self._send(400, {'error': 'bad json'})
        v = visitor(vid)
        p = b.get('persona')
        if self.path != '/api/config' and p not in PERSONAS:
            return self._send(400, {'error': 'unknown persona'})
        st = v.get(p)
        if self.path == '/api/login':
            return self._send(200, {'url': login_url(p, st)})
        if self.path == '/api/exchange':
            return self._send(200, exchange(p, st, b.get('callback', '')))
        if self.path == '/api/refresh':
            return self._send(200, {'ok': refresh(p, st), 'status': _status(st)})
        if self.path == '/api/logout':
            st.update(token=None, sessions={}, verifier=None)
            _forget(p)
            return self._send(200, {'ok': True})
        if self.path == '/api/config':
            if PUBLIC:
                return self._send(403, {'error': 'settings are fixed on the public deployment'})
            if b.get('clientId'):
                CFG['clientId'] = b['clientId'].strip()
            if b.get('domain'):
                CFG['domain'] = b['domain'].strip().rstrip('/')
            return self._send(200, {'ok': True})
        if self.path == '/api/rpc':
            url = (b.get('url') or '').strip()
            if not url_allowed(url):
                return self._send(400, {'error': 'MCP server URL not allowed' + (f" (allowed hosts: {', '.join(CFG['allowedHosts'])})" if PUBLIC else ' (must be https)')})
            return self._send(200, rpc(p, st, url, b.get('method'), b.get('params')))
        self._send(404, {'error': 'not found'})


if __name__ == '__main__':
    if not CFG['domain'] or not CFG['clientId']:
        raise SystemExit('Missing settings: copy config.example.json to config.json (or set SF_DOMAIN / SF_CLIENT_ID).')
    print(f"MCP tester on http://{HOST}:{PORT}  mode={'PUBLIC (per-visitor sessions, no disk)' if PUBLIC else 'local'}")
    ThreadingHTTPServer((HOST, PORT), H).serve_forever()
