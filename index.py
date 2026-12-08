"""Vercel serverless backend for the MCP tester (Python standard library only).

All /api/* requests are rewritten here (see vercel.json). There is no server-side storage: each visitor's
PKCE verifier, tokens and MCP session ids live in their own encrypted, HttpOnly cookies (one per persona).

Required environment variables (Vercel -> Project -> Settings -> Environment Variables):
  SESSION_SECRET   long random string used to encrypt/sign cookies (e.g. `openssl rand -hex 32`)
  SF_DOMAIN        https://<your-domain>.my.salesforce.com
  SF_CLIENT_ID     External Client App consumer key
  MCP_SERVERS      JSON list, e.g. [{"name":"orders","url":"https://api.salesforce.com/platform/mcp/v1/..."}]
Optional:
  READER_USERNAME  pre-fills the Reader login;  ADMIN_USERNAME  pre-fills the Admin login
  SAMPLES          JSON object of default tool inputs, e.g. {"accountName":"Acme"}
  SF_REDIRECT_URI  defaults to https://claude.ai/api/mcp/auth_callback (must be on the External Client App)
  ALLOWED_MCP_HOSTS comma-separated extra MCP hostnames
"""
import base64, hashlib, hmac, json, os, re, secrets, ssl, time, urllib.error, urllib.parse, urllib.request, zlib
from http.server import BaseHTTPRequestHandler

ENV = os.environ.get
CA = '/etc/ssl/cert.pem'
CTX = ssl.create_default_context(cafile=CA) if os.path.exists(CA) else ssl.create_default_context()
COOKIE_AGE = 8 * 3600


def _cfg():
    servers = json.loads(ENV('MCP_SERVERS') or '[]')
    extra = [h.strip() for h in (ENV('ALLOWED_MCP_HOSTS') or '').split(',') if h.strip()]
    return {
        'domain': (ENV('SF_DOMAIN') or '').rstrip('/'),
        'clientId': ENV('SF_CLIENT_ID') or '',
        'redirect': ENV('SF_REDIRECT_URI') or 'https://claude.ai/api/mcp/auth_callback',
        'scope': 'mcp_api custom_permissions refresh_token',
        'servers': servers,
        'samples': json.loads(ENV('SAMPLES') or '{}'),
        'allowedHosts': sorted({urllib.parse.urlparse(s['url']).hostname for s in servers} | {'api.salesforce.com'} | set(extra)),
    }


CFG = _cfg()
PERSONAS = {
    'admin': {'label': 'Admin', 'desc': 'Read & write permission set', 'hint': ENV('ADMIN_USERNAME') or ''},
    'reader': {'label': 'Reader', 'desc': 'Read-only permission set', 'hint': ENV('READER_USERNAME') or ''},
}

# ---- encrypted cookies (HMAC-SHA256 keystream + encrypt-then-MAC) ------------------------------------
_SECRET = (ENV('SESSION_SECRET') or '').encode()
_EK = hmac.new(_SECRET, b'mcpt-enc', hashlib.sha256).digest()
_MK = hmac.new(_SECRET, b'mcpt-mac', hashlib.sha256).digest()


def _keystream(nonce, n):
    out, ctr = bytearray(), 0
    while len(out) < n:
        out += hmac.new(_EK, nonce + ctr.to_bytes(8, 'big'), hashlib.sha256).digest()
        ctr += 1
    return bytes(out[:n])


def seal(name, obj):
    pt = zlib.compress(json.dumps({'exp': int(time.time()) + COOKIE_AGE, 'd': obj}, separators=(',', ':')).encode())
    nonce = secrets.token_bytes(16)
    ct = bytes(a ^ b for a, b in zip(pt, _keystream(nonce, len(pt))))
    tag = hmac.new(_MK, name.encode() + nonce + ct, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(nonce + ct + tag).decode().rstrip('=')


def unseal(name, val):
    try:
        raw = base64.urlsafe_b64decode(val + '=' * (-len(val) % 4))
        nonce, ct, tag = raw[:16], raw[16:-32], raw[-32:]
        if not hmac.compare_digest(tag, hmac.new(_MK, name.encode() + nonce + ct, hashlib.sha256).digest()):
            return None
        o = json.loads(zlib.decompress(bytes(a ^ b for a, b in zip(ct, _keystream(nonce, len(ct))))))
        return o['d'] if o.get('exp', 0) > time.time() else None
    except Exception:
        return None


# ---- helpers -----------------------------------------------------------------------------------------
def _claims(tok):
    try:
        part = tok.split('.')[1]
        return json.loads(base64.urlsafe_b64decode(part + '=' * (-len(part) % 4)))
    except Exception:
        return {}


def _status(st):
    t = st.get('token')
    if not t:
        return {'connected': False}
    c = _claims(t.get('access_token', ''))
    exp = c.get('exp') or (int(t.get('issued_at', '0')) / 1000 + int(t.get('expires_in', 0) or 0))
    return {'connected': True, 'userId': t.get('id', '').rsplit('/', 1)[-1], 'scope': t.get('scope'),
            'format': t.get('token_format'), 'expiresIn': int(exp - time.time()) if exp else None,
            'hasRefresh': bool(t.get('refresh_token'))}


def _http(url, data=None, headers=None):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method='POST')
    t0 = time.time()
    try:
        r = urllib.request.urlopen(req, context=CTX, timeout=25)
        return r.status, dict(r.headers), r.read().decode('utf-8', 'replace'), round((time.time() - t0) * 1000)
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode('utf-8', 'replace'), round((time.time() - t0) * 1000)
    except Exception as e:
        return 0, {}, f'{type(e).__name__}: {e}', round((time.time() - t0) * 1000)


def _token_req(form):
    s, _, body, _ = _http(CFG['domain'] + '/services/oauth2/token', urllib.parse.urlencode(form).encode(),
                          {'Content-Type': 'application/x-www-form-urlencoded'})
    try:
        return s, json.loads(body)
    except Exception:
        return s, {'error': 'bad_response', 'error_description': body[:300]}


def _slim(tok):
    """Keep only what the app needs so the cookie stays under the 4 KB browser limit."""
    return {k: tok[k] for k in ('access_token', 'refresh_token', 'id', 'issued_at', 'expires_in', 'scope', 'token_format') if k in tok}


# ---- OAuth -------------------------------------------------------------------------------------------
def login_url(p, st):
    v = secrets.token_urlsafe(64)[:96]
    st['verifier'] = v
    ch = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).decode().rstrip('=')
    q = {'response_type': 'code', 'client_id': CFG['clientId'], 'redirect_uri': CFG['redirect'], 'scope': CFG['scope'],
         'code_challenge': ch, 'code_challenge_method': 'S256', 'prompt': 'login'}
    if PERSONAS[p]['hint']:
        q['login_hint'] = PERSONAS[p]['hint']
    return CFG['domain'] + '/services/oauth2/authorize?' + urllib.parse.urlencode(q, quote_via=urllib.parse.quote)


def exchange(st, pasted):
    pasted = (pasted or '').strip()
    m = re.search(r'[?&]code=([^&\s]+)', pasted)
    if not m and (not pasted or pasted.lower().startswith('http')):
        return {'ok': False, 'error': 'No code found. Copy the FULL address bar URL - it must contain "?code=..."'}
    if not st.get('verifier'):
        return {'ok': False, 'error': 'Click "Get login link" first (no PKCE verifier for this user).'}
    s, d = _token_req({'grant_type': 'authorization_code', 'code': urllib.parse.unquote(m.group(1) if m else pasted),
                       'client_id': CFG['clientId'], 'redirect_uri': CFG['redirect'], 'code_verifier': st['verifier']})
    if 'access_token' not in d:
        return {'ok': False, 'error': f"{d.get('error')}: {d.get('error_description')} (HTTP {s})"}
    st.update(token=_slim(d), sessions={}, verifier=None)
    return {'ok': True, 'status': _status(st)}


def refresh(st):
    t = st.get('token')
    if not t or not t.get('refresh_token'):
        return False
    s, d = _token_req({'grant_type': 'refresh_token', 'refresh_token': t['refresh_token'], 'client_id': CFG['clientId']})
    if 'access_token' not in d:
        return False
    d.setdefault('refresh_token', t['refresh_token'])
    st.update(token=_slim(d), sessions={})
    return True


# ---- MCP ---------------------------------------------------------------------------------------------
def _parse_mcp(body):
    body = body.strip()
    if body[:1] in '{[':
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
    if not st.get('token'):
        return {'ok': False, 'httpStatus': 0, 'error': f'{PERSONAS[p]["label"]} is not signed in.'}
    sess = st.setdefault('sessions', {})
    if url not in sess:
        s, sid, body, ms = _mcp_post(st, url, {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {
            'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 'mcp-tester', 'version': '1.1'}}})
        if s == 401 and _retry and refresh(st):
            return rpc(p, st, url, method, params, False)
        if s != 200:
            return {'ok': False, 'httpStatus': s, 'error': 'initialize failed', 'raw': body[:4000], 'ms': ms}
        info = (_parse_mcp(body) or {}).get('result', {}).get('serverInfo') or {}
        sess.clear()  # keep one session per persona to keep the cookie small
        sess[url] = {'sid': sid, 'server': {'name': info.get('name'), 'version': info.get('version')}}
        _mcp_post(st, url, {'jsonrpc': '2.0', 'method': 'notifications/initialized'}, sid)
    srv = sess[url]
    s, _, body, ms = _mcp_post(st, url, {'jsonrpc': '2.0', 'id': secrets.randbelow(10**9), 'method': method,
                                         'params': params or {}}, srv['sid'])
    if s in (401, 404) and _retry:
        sess.pop(url, None)
        if s == 401:
            refresh(st)
        return rpc(p, st, url, method, params, False)
    parsed = _parse_mcp(body)
    return {'ok': s == 200 and isinstance(parsed, dict) and 'error' not in parsed, 'httpStatus': s, 'ms': ms,
            'server': srv.get('server'), 'response': parsed, 'raw': None if parsed else body[:4000]}


def url_allowed(url):
    u = urllib.parse.urlparse(url)
    return u.scheme == 'https' and u.hostname in CFG['allowedHosts']


# ---- HTTP handler ------------------------------------------------------------------------------------
class handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *a):
        pass

    def _cookies(self):
        out = {}
        for part in (self.headers.get('Cookie') or '').split(';'):
            k, _, v = part.strip().partition('=')
            if k:
                out[k] = v
        return out

    def _persona_state(self, p):
        return unseal(f'mcpt_{p}', self._cookies().get(f'mcpt_{p}', '')) or {'verifier': None, 'token': None, 'sessions': {}}

    def _send(self, code, obj, set_state=None):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        for p, st in (set_state or {}).items():
            name = f'mcpt_{p}'
            if st is None:
                self.send_header('Set-Cookie', f'{name}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0')
                continue
            val = seal(name, st)
            if len(val) > 3900:  # browser limit ~4 KB: drop cached MCP sessions first
                st['sessions'] = {}
                val = seal(name, st)
            self.send_header('Set-Cookie', f'{name}={val}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={COOKIE_AGE}')
        self.end_headers()
        self.wfile.write(data)

    def _route(self):
        return urllib.parse.urlparse(self.path).path.rstrip('/').rsplit('/', 1)[-1]

    def _misconfigured(self):
        missing = [k for k, v in (('SESSION_SECRET', _SECRET), ('SF_DOMAIN', CFG['domain']),
                                  ('SF_CLIENT_ID', CFG['clientId']), ('MCP_SERVERS', CFG['servers'])) if not v]
        if missing:
            self._send(500, {'error': 'Missing Vercel environment variables: ' + ', '.join(missing)})
            return True
        return False

    def do_GET(self):
        if self._misconfigured():
            return
        r = self._route()
        if r == 'healthz':
            return self._send(200, {'ok': True})
        if r == 'state':
            return self._send(200, {'public': True,
                                    'config': {k: CFG[k] for k in ('domain', 'clientId', 'servers', 'samples')},
                                    'personas': {p: {**PERSONAS[p], **_status(self._persona_state(p))} for p in PERSONAS}})
        self._send(404, {'error': 'not found'})

    def do_POST(self):
        if self._misconfigured():
            return
        origin = self.headers.get('Origin')
        host = self.headers.get('X-Forwarded-Host') or self.headers.get('Host')
        if origin and urllib.parse.urlparse(origin).netloc != host:
            return self._send(403, {'error': 'bad origin'})
        n = min(int(self.headers.get('Content-Length') or 0), 200_000)
        try:
            b = json.loads(self.rfile.read(n) or b'{}')
        except Exception:
            return self._send(400, {'error': 'bad json'})
        r = self._route()
        if r == 'config':
            return self._send(403, {'error': 'settings are fixed on the public deployment'})
        p = b.get('persona')
        if p not in PERSONAS:
            return self._send(400, {'error': 'unknown persona'})
        st = self._persona_state(p)
        if r == 'login':
            url = login_url(p, st)
            return self._send(200, {'url': url}, {p: st})
        if r == 'exchange':
            res = exchange(st, b.get('callback', ''))
            return self._send(200, res, {p: st})
        if r == 'refresh':
            ok = refresh(st)
            return self._send(200, {'ok': ok, 'status': _status(st)}, {p: st})
        if r == 'logout':
            return self._send(200, {'ok': True}, {p: None})
        if r == 'rpc':
            url = (b.get('url') or '').strip()
            if not url_allowed(url):
                return self._send(400, {'error': 'MCP server URL not allowed (allowed hosts: ' + ', '.join(CFG['allowedHosts']) + ')'})
            res = rpc(p, st, url, b.get('method'), b.get('params'))
            return self._send(200, res, {p: st})
        self._send(404, {'error': 'not found'})
