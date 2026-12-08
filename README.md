# MCP Tester — Salesforce hosted MCP servers

A tiny local web app to test **Salesforce hosted MCP servers** (custom servers built from Flows, Apex actions,
or the standard SObject tools) as two different users side by side — e.g. an **Admin** with a read & write
permission set and a **Reader** with a read-only permission set.

- OAuth 2.0 **Authorization Code + PKCE** against an External Client App (no client secret)
- MCP Streamable HTTP: `initialize` → `tools/list` → `tools/call`
- Auto-generated forms from each tool's input schema (Flow tools' `{"inputs":[{...}]}` wrapper handled)
- Run as **Admin**, **Reader** or **Both** and compare results (✅ / ❌ with the Salesforce error)
- Works with Salesforce directly or through an API gateway (e.g. MuleSoft Flex Gateway with JWT validation)
- Python standard library only — no dependencies

## Run locally
```bash
cp config.example.json config.json   # then edit it
python3 server.py                    # http://127.0.0.1:8765
```

`config.json` (git-ignored) or environment variables:

| Key | Env var | Meaning |
|---|---|---|
| `domain` | `SF_DOMAIN` | `https://<your-domain>.my.salesforce.com` |
| `clientId` | `SF_CLIENT_ID` | External Client App consumer key |
| `readerUsername` | `READER_USERNAME` | pre-fills the Reader login (`login_hint`) |
| `servers` | `MCP_SERVERS` (JSON) | list of `{name, url}` MCP servers |
| `samples` | — | default values for tool inputs |
| — | `HOST`, `PORT` | listen address (default `127.0.0.1:8765`) |

## Salesforce setup (summary)
1. **External Client App**: OAuth on, callback `https://claude.ai/api/mcp/auth_callback` (the tester uses a
   "paste the callback URL" step, so any registered callback works), scopes `mcp_api`, `refresh_token`,
   `custom_permissions`, ✅ Authorization Code and Credentials Flow, ✅ Require PKCE,
   ☐ Require secret for Web Server Flow, ✅ Issue JWT-based access tokens.
2. **Permission sets**: one read-only, one read & write, each with **API Enabled**.
3. **Users**: a dedicated user per access level (Minimum Access profile + one permission set).
4. **Flows** as tools (Autolaunched, *How to Run the Flow = User Context*), added to a custom server in
   **Setup → MCP Servers**, then activated.

## Sign-in flow
Click **Get login link** → sign in (use an incognito window for the second user) → Salesforce redirects to
the callback page → copy the full URL from the address bar → paste it into the tester → **Connect**.

## Security notes
- Binds to `127.0.0.1` by default; cross-origin POSTs are rejected.
- Tokens are held in memory and cached in `~/.sf-pkce/ui_<persona>.json` (mode 600). Never commit them.
- **Do not deploy this publicly as-is**: sign-ins are per persona, *shared by everyone who can open the page*.
  Add authentication / per-visitor sessions before hosting it anywhere.
