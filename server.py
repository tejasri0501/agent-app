#!/usr/bin/env python3
"""Local MCP tester for Salesforce-hosted MCP servers (PKCE login, two personas).
Run:  python3 -I server.py   then open http://127.0.0.1:8765
Tokens are kept in memory and in ~/.sf-pkce/ui_<persona>.json (chmod 600). Binds to 127.0.0.1 only.
"""
import base64, hashlib, json, os, re, secrets, ssl, time, urllib.error, urllib.parse, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
STORE = os.path.expanduser('~/.sf-pkce')
PORT = int(os.environ.get('PORT', '8765'))
HOST = os.environ.get('HOST', '127.0.0.1')
CA = '/etc/ssl/cert.pem'
CTX = ssl.create_default_context(cafile=CA) if os.path.exists(CA) else ssl.create_default_context()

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
    c.setdefault('samples', {})
    c.setdefault('readerUsername', env('READER_USERNAME') or '')
    return c


CFG = _load_config()
PERSONAS = {
    'admin': {'label': 'Admin', 'desc': 'Read & write permission set', 'hint': CFG.get('adminUsername', '')},
    'reader': {'label': 'Reader', 'desc': 'Read-only permission set', 'hint': CFG['readerUsername']},
}
STATE = {p: {'verifier': None, 'token': None, 'sessions': {}} for p in PERSONAS}


def _save(p):
    os.makedirs(STORE, exist_ok=True)
    f = os.path.join(STORE, f'ui_{p}.json')
    with open(os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as fh:
        json.dump(STATE[p]['token'], fh)


def _load():
    for p in PERSONAS:
        f = os.path.join(STORE, f'ui_{p}.json')
        if os.path.exists(f):
            try:
                STATE[p]['token'] = json.load(open(f))
            except Exception:
                pass


def _claims(tok):
    try:
        part = tok.split('.')[1]
        return json.loads(base64.urlsafe_b64decode(part + '=' * (-len(part) % 4)))
    except Exception:
        return {}


def _status(p):
    t = STATE[p]['token']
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


def login_url(p):
    v = secrets.token_urlsafe(64)[:96]
    STATE[p]['verifier'] = v
    ch = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).decode().rstrip('=')
    q = {'response_type': 'code', 'client_id': CFG['clientId'], 'redirect_uri': CFG['redirect'], 'scope': CFG['scope'],
         'code_challenge': ch, 'code_challenge_method': 'S256'}
    if PERSONAS[p]['hint']:
        q.update(prompt='login', login_hint=PERSONAS[p]['hint'])
    return CFG['domain'] + '/services/oauth2/authorize?' + urllib.parse.urlencode(q, quote_via=urllib.parse.quote)


def exchange(p, pasted):
    pasted = pasted.strip()
    m = re.search(r'[?&]code=([^&\s]+)', pasted)
    code = urllib.parse.unquote(m.group(1) if m else pasted)
    if not STATE[p]['verifier']:
        return {'ok': False, 'error': 'Click "Get login link" first (no PKCE verifier for this persona).'}
    st, d = _token_req({'grant_type': 'authorization_code', 'code': code, 'client_id': CFG['clientId'],
                        'redirect_uri': CFG['redirect'], 'code_verifier': STATE[p]['verifier']})
    if 'access_token' not in d:
        return {'ok': False, 'error': f"{d.get('error')}: {d.get('error_description')} (HTTP {st})"}
    STATE[p].update(token=d, sessions={}, verifier=None)
    _save(p)
    return {'ok': True, 'status': _status(p)}


def refresh(p):
    t = STATE[p]['token']
    if not t or not t.get('refresh_token'):
        return False
    st, d = _token_req({'grant_type': 'refresh_token', 'refresh_token': t['refresh_token'], 'client_id': CFG['clientId']})
    if 'access_token' not in d:
        return False
    d.setdefault('refresh_token', t['refresh_token'])
    STATE[p].update(token=d, sessions={})
    _save(p)
    return True


def _parse_mcp(body):
    body = body.strip()
    if body.startswith('{') or body.startswith('['):
        try:
            return json.loads(body)
        except Exception:
            pass
    datas = [ln[5:].strip() for ln in body.splitlines() if ln.startswith('data:')]
    for d in reversed(datas):
        try:
            return json.loads(d)
        except Exception:
            continue
    return None


def _mcp_post(p, url, payload, sid=None):
    tok = STATE[p]['token']['access_token']
    h = {'Authorization': 'Bearer ' + tok, 'Content-Type': 'application/json',
         'Accept': 'application/json, text/event-stream', 'MCP-Protocol-Version': '2025-06-18'}
    if sid:
        h['mcp-session-id'] = sid
    st, hdrs, body, ms = _http(url, json.dumps(payload).encode(), h)
    lower = {k.lower(): v for k, v in hdrs.items()}
    return st, lower.get('mcp-session-id'), body, ms


def rpc(p, url, method, params, _retry=True):
    if not STATE[p]['token']:
        return {'ok': False, 'httpStatus': 0, 'error': f'{PERSONAS[p]["label"]} is not signed in.'}
    sess = STATE[p]['sessions']
    if url not in sess:
        st, sid, body, ms = _mcp_post(p, url, {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {
            'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 'local-mcp-tester', 'version': '1.0'}}})
        if st == 401 and _retry and refresh(p):
            return rpc(p, url, method, params, False)
        if st != 200:
            return {'ok': False, 'httpStatus': st, 'error': 'initialize failed', 'raw': body[:4000], 'ms': ms}
        sess[url] = {'sid': sid, 'server': (_parse_mcp(body) or {}).get('result', {}).get('serverInfo')}
        _mcp_post(p, url, {'jsonrpc': '2.0', 'method': 'notifications/initialized'}, sid)
    s = sess[url]
    st, _, body, ms = _mcp_post(p, url, {'jsonrpc': '2.0', 'id': int(time.time() * 1000) % 10**9, 'method': method, 'params': params or {}}, s['sid'])
    if st in (401, 404) and _retry:
        sess.pop(url, None)
        if st == 401:
            refresh(p)
        return rpc(p, url, method, params, False)
    parsed = _parse_mcp(body)
    return {'ok': st == 200 and isinstance(parsed, dict) and 'error' not in parsed, 'httpStatus': st, 'ms': ms,
            'server': s.get('server'), 'response': parsed, 'raw': None if parsed else body[:4000]}


class H(BaseHTTPRequestHandler):
    def log_message(self, fmt, *a):
        pass

    def _send(self, code, obj, ctype='application/json'):
        data = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path in ('/', '/index.html'):
            return self._send(200, open(os.path.join(HERE, 'index.html'), 'rb').read(), 'text/html; charset=utf-8')
        if self.path == '/api/state':
            return self._send(200, {'config': {k: CFG[k] for k in ('domain', 'clientId', 'servers', 'samples')},
                                    'personas': {p: {**PERSONAS[p], **_status(p)} for p in PERSONAS}})
        self._send(404, {'error': 'not found'})

    def do_POST(self):
        if self.headers.get('Origin') not in (None, f'http://127.0.0.1:{PORT}', f'http://localhost:{PORT}'):
            return self._send(403, {'error': 'bad origin'})
        n = int(self.headers.get('Content-Length') or 0)
        try:
            b = json.loads(self.rfile.read(n) or b'{}')
        except Exception:
            return self._send(400, {'error': 'bad json'})
        p = b.get('persona')
        if p is not None and p not in PERSONAS:
            return self._send(400, {'error': 'unknown persona'})
        if self.path == '/api/login':
            return self._send(200, {'url': login_url(p)})
        if self.path == '/api/exchange':
            return self._send(200, exchange(p, b.get('callback', '')))
        if self.path == '/api/refresh':
            return self._send(200, {'ok': refresh(p), 'status': _status(p)})
        if self.path == '/api/logout':
            STATE[p].update(token=None, sessions={}, verifier=None)
            f = os.path.join(STORE, f'ui_{p}.json')
            if os.path.exists(f):
                os.remove(f)
            return self._send(200, {'ok': True})
        if self.path == '/api/config':
            if b.get('clientId'):
                CFG['clientId'] = b['clientId'].strip()
            if b.get('domain'):
                CFG['domain'] = b['domain'].strip().rstrip('/')
            return self._send(200, {'ok': True})
        if self.path == '/api/rpc':
            url = (b.get('url') or '').strip()
            if not url.startswith('https://'):
                return self._send(400, {'error': 'server URL must be https'})
            return self._send(200, rpc(p, url, b.get('method'), b.get('params')))
        self._send(404, {'error': 'not found'})


if __name__ == '__main__':
    if not CFG['domain'] or not CFG['clientId']:
        raise SystemExit('Missing settings: copy config.example.json to config.json (or set SF_DOMAIN / SF_CLIENT_ID).')
    _load()
    print(f'MCP tester running on http://{HOST}:{PORT}  (Ctrl+C to stop)')
    ThreadingHTTPServer((HOST, PORT), H).serve_forever()
