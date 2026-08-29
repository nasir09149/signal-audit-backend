# Signal Audit backend

Fetches a target site's real HTTP response headers so the Signal Audit
frontend can score them, instead of requiring pasted headers.

This **cannot** run inside the Claude.ai chat/artifact sandbox — it needs a
real server process with outbound internet access. Deploy it to any of the
options below (all have a free tier).

## What it does
- `POST /scan` with JSON body `{ "url": "https://example.com" }`
- Follows redirects (up to 5), re-validating the destination at every hop
- Returns final URL, HTTP status, HTTPS flag, redirect chain, all response
  headers, `Set-Cookie` values, and scan time — as JSON
- Blocks requests to localhost, private IP ranges (10/8, 172.16/12,
  192.168/16, 127/8, link-local incl. the `169.254.169.254` cloud metadata
  address, CGNAT), and pins DNS resolution per-request to prevent
  [DNS-rebinding](https://en.wikipedia.org/wiki/DNS_rebinding) SSRF bypasses
- Enforces an 8s per-hop timeout and a 2MB response-body cap

## Deploy options

### Option A — Render.com (easiest, free tier)
1. Push this `backend/` folder to a GitHub repo.
2. On [render.com](https://render.com) → New → Web Service → connect the repo.
3. Build command: `npm install`. Start command: `npm start`.
4. Once deployed, Render gives you a URL like `https://signal-audit-xyz.onrender.com`.
5. (Optional) Set an `ALLOWED_ORIGINS` environment variable to your frontend's
   origin instead of leaving it open to `*`.

### Option B — Railway.app / Fly.io
Same idea: push the repo, point the platform at `npm start`, it'll detect
Node automatically from `package.json`.

### Option C — Run it yourself on a VPS
```bash
cd backend
npm install
PORT=8787 ALLOWED_ORIGINS=https://yourfrontend.example npm start
```
Put it behind Nginx/Caddy with TLS if it's reachable from the public internet.

### Option D — Serverless (Vercel/Netlify functions)
The `/scan` handler logic can be moved into a serverless function file
almost as-is (it's a single request/response, no persistent state). You'd
wrap the route body in the platform's handler signature instead of Express's
`app.post`.

## Wiring up the frontend
Once deployed, open `signal-audit.html`, find the `API_BASE` constant near
the top of the `<script>` block, and set it to your deployed URL, e.g.:
```js
const API_BASE = 'https://signal-audit-xyz.onrender.com';
```

## Known limitations (be upfront with users about these)
- Free-tier hosts often sleep after inactivity — first scan after idle time
  may take a few extra seconds while the service wakes up.
- Some sites block requests without a browser-like `User-Agent` or from
  known cloud IP ranges (Cloudflare, Akamai, etc. sometimes challenge these)
  — a scan can legitimately fail for reasons unrelated to your code.
- This checks response headers only; it does not execute JavaScript, so it
  won't catch headers set only via client-side `<meta>` tags for things CSP
  supports that way (rare, but technically valid for CSP specifically).
