# JSON API with one API key — short design

Owner, 2026-12-25: "deploy fully accessible API and API key management on pivpnweb so I can deploy
a MCP server at nodebo"; "just 1 API key is enough"; "read write".

- One key, full read/write. Made in the web UI (header key button → sheet): Create / Replace /
  Delete. Shown once; only its SHA-256 is stored (`$PIVPN_WEB_STATE/api_key.json`, mode 600,
  with created / last_used). No key → API answers 401 "API disabled". Replacing cuts the old key.
- Auth: `Authorization: Bearer <key>`; constant-time compare. Keys are `pvw_` + 43 url-safe chars
  (256 bits), so no rate limit / slow hash needed.
- Endpoints (JSON): GET /api/v1/status · GET /api/v1/clients · GET /api/v1/clients/<name> ·
  POST /api/v1/clients {display_name, name?} → 201 with config · PATCH /api/v1/clients/<name>
  {display_name} · POST /api/v1/clients/<name>/enable|disable · DELETE /api/v1/clients/<name> ·
  GET /api/v1/clients/<name>/config.
- Same name rules as the web UI (≤15, PiVPN charset); unknown client → 404; existing → 409.
- Reachability (how Nodebo gets to it) is a separate decision; the API is served wherever the panel is.
- Builder's calls: the plaintext key is rendered once in the POST response (not flashed into the
  signed-but-readable session cookie); last_used is written at most every 10 minutes.
