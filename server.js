// Signal Audit — header-fetching backend
//
// Purpose: given a URL, safely fetch that site's real HTTP response headers
// and return them as JSON so the frontend can run its existing 10-channel
// security-header scoring engine against real data instead of pasted text.
//
// This file is meant to be deployed somewhere with outbound internet access
// (Render, Railway, Fly.io, a VPS, or adapted into a serverless function).
// It will NOT run inside the Claude.ai chat/artifact sandbox.

import express from 'express';
import http from 'node:http';
import https from 'node:https';
import dns from 'node:dns/promises';
import net from 'node:net';
import { URL } from 'node:url';

const app = express();
app.use(express.json());

// ---- Config -----------------------------------------------------------
const PORT = process.env.PORT || 8787;
const REQUEST_TIMEOUT_MS = 8000;       // per-hop timeout (connect+headers)
const MAX_REDIRECTS = 5;
const MAX_RESPONSE_BYTES = 2_000_000;  // stop reading body after 2MB (we only need headers)
// Comma-separated list of allowed frontend origins, e.g. "https://myapp.com,https://staging.myapp.com"
// Use "*" (default) only while testing locally.
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '*').split(',').map(s => s.trim());

// ---- CORS ---------------------------------------------------------------
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (ALLOWED_ORIGINS.includes('*')) {
    res.setHeader('Access-Control-Allow-Origin', '*');
  } else if (origin && ALLOWED_ORIGINS.includes(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
  }
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

// ---- SSRF guard: private / reserved IP detection -------------------------
function isPrivateIPv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some(n => Number.isNaN(n))) return true; // malformed -> reject
  const [a, b] = parts;
  if (a === 0) return true;                         // "this" network
  if (a === 10) return true;                         // RFC1918
  if (a === 127) return true;                         // loopback
  if (a === 169 && b === 254) return true;            // link-local incl. cloud metadata (169.254.169.254)
  if (a === 172 && b >= 16 && b <= 31) return true;    // RFC1918
  if (a === 192 && b === 168) return true;             // RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true;   // CGNAT
  if (a >= 224) return true;                           // multicast / reserved / broadcast range
  return false;
}

function isPrivateIPv6(ip) {
  const lower = ip.toLowerCase();
  if (lower === '::1' || lower === '::') return true;                 // loopback / unspecified
  if (lower.startsWith('fc') || lower.startsWith('fd')) return true;   // unique local (fc00::/7)
  if (lower.startsWith('fe80')) return true;                          // link-local
  if (lower.startsWith('::ffff:')) {                                  // IPv4-mapped IPv6
    return isPrivateIPv4(lower.split(':').pop());
  }
  return false;
}

function isPrivateIP(ip) {
  const fam = net.isIP(ip);
  if (fam === 4) return isPrivateIPv4(ip);
  if (fam === 6) return isPrivateIPv6(ip);
  return true; // not a recognizable IP -> treat as unsafe
}

const BLOCKED_HOSTNAME_SUFFIXES = ['.local', '.internal', '.localhost'];

// Resolves a hostname and returns ONE validated public IP to connect to.
// Rejecting here, then resolving again inside the HTTP library, would be a
// classic DNS-rebinding TOCTOU bug — so instead we return the specific IP
// and pin the actual connection to it (see fetchOnce below).
async function resolvePinnedPublicIP(hostname) {
  const lowerHost = hostname.toLowerCase();
  if (lowerHost === 'localhost' || BLOCKED_HOSTNAME_SUFFIXES.some(s => lowerHost.endsWith(s))) {
    throw new Error(`Refusing to scan "${hostname}" (local/internal hostname).`);
  }
  if (net.isIP(hostname)) {
    if (isPrivateIP(hostname)) throw new Error(`Refusing to scan private/reserved IP ${hostname}.`);
    return { ip: hostname, family: net.isIP(hostname) };
  }
  let records;
  try {
    records = await dns.lookup(hostname, { all: true });
  } catch (e) {
    throw new Error(`DNS lookup failed for "${hostname}": ${e.code || e.message}`);
  }
  if (!records.length) throw new Error(`DNS lookup for "${hostname}" returned no addresses.`);
  const publicRecords = records.filter(r => !isPrivateIP(r.address));
  if (!publicRecords.length) {
    throw new Error(`"${hostname}" resolves only to private/reserved IP addresses.`);
  }
  const v4 = publicRecords.find(r => r.family === 4);
  const chosen = v4 || publicRecords[0];
  return { ip: chosen.address, family: chosen.family };
}

// ---- Single HTTP hop, with DNS pinned to the pre-validated IP -----------
function fetchOnce(targetUrl, pinnedIP, pinnedFamily, timeoutMs) {
  return new Promise((resolve, reject) => {
    const u = new URL(targetUrl);
    const isHttps = u.protocol === 'https:';
    const lib = isHttps ? https : http;

    const req = lib.request({
      hostname: u.hostname,               // kept as the real hostname for Host header / TLS SNI
      port: u.port || (isHttps ? 443 : 80),
      path: u.pathname + u.search,
      method: 'GET',
      headers: {
        'User-Agent': 'SignalAudit/1.0 (+security-header-scanner)',
        'Accept': 'text/html,*/*'
      },
      // Pin the DNS resolution to the IP we already validated, instead of
      // letting Node re-resolve the hostname (which is what a rebinding
      // attack exploits: the name resolves to a public IP during our check,
      // then to 127.0.0.1/169.254.169.254 during the real request).
      lookup: (_hostname, _opts, cb) => cb(null, pinnedIP, pinnedFamily),
      servername: isHttps ? u.hostname : undefined, // correct SNI + cert hostname validation
      timeout: timeoutMs
    }, (res) => {
      let received = 0;
      const chunks = [];
      res.on('data', (chunk) => {
        received += chunk.length;
        if (received <= MAX_RESPONSE_BYTES) chunks.push(chunk);
        if (received > MAX_RESPONSE_BYTES) res.destroy(); // stop reading, we only need headers
      });
      res.on('end', () => resolve(res));
      res.on('error', reject);
      res.on('close', () => resolve(res)); // handles the destroy() above too
    });

    req.on('timeout', () => req.destroy(new Error('Request timed out.')));
    req.on('error', (e) => reject(e));
    req.end();
  });
}

function classifyError(err) {
  const msg = err.message || String(err);
  if (/timed out/i.test(msg)) return 'Request timed out.';
  if (/CERT|SSL|TLS/i.test(msg) || err.code?.startsWith('ERR_TLS')) return `HTTPS/certificate error: ${msg}`;
  if (err.code === 'ENOTFOUND' || err.code === 'EAI_AGAIN') return 'DNS lookup failed — the hostname could not be resolved.';
  if (err.code === 'ECONNREFUSED') return 'Connection refused by the target host.';
  if (err.code === 'ECONNRESET') return 'Connection was reset by the target host.';
  return msg;
}

// ---- Route ----------------------------------------------------------------
app.post('/scan', async (req, res) => {
  const started = Date.now();
  try {
    let { url } = req.body || {};
    if (!url || typeof url !== 'string') return res.status(400).json({ ok: false, error: 'Missing "url".' });
    url = url.trim();
    if (!/^https?:\/\//i.test(url)) url = 'https://' + url;

    let current;
    try {
      current = new URL(url);
    } catch {
      return res.status(400).json({ ok: false, error: 'That is not a valid URL.' });
    }
    if (!['http:', 'https:'].includes(current.protocol)) {
      return res.status(400).json({ ok: false, error: 'Only http:// and https:// URLs are allowed.' });
    }

    const redirectChain = [];
    let finalRes = null;

    for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
      const { ip, family } = await resolvePinnedPublicIP(current.hostname);
      const r = await fetchOnce(current.toString(), ip, family, REQUEST_TIMEOUT_MS);

      if ([301, 302, 303, 307, 308].includes(r.statusCode) && r.headers.location) {
        if (hop === MAX_REDIRECTS) {
          return res.status(400).json({ ok: false, error: `Too many redirects (>${MAX_REDIRECTS}).` });
        }
        let next;
        try {
          next = new URL(r.headers.location, current);
        } catch {
          return res.status(400).json({ ok: false, error: 'Redirected to an invalid URL.' });
        }
        if (!['http:', 'https:'].includes(next.protocol)) {
          return res.status(400).json({ ok: false, error: 'Redirected to a disallowed URL scheme.' });
        }
        redirectChain.push({ from: current.toString(), to: next.toString(), status: r.statusCode });
        current = next;
        continue; // loop re-validates the new hostname's IP before connecting — closes the redirect-to-internal-IP hole
      }
      finalRes = r;
      break;
    }

    if (!finalRes) {
      return res.status(400).json({ ok: false, error: 'Could not complete the request.' });
    }

    const headersObj = {};
    const setCookies = [];
    for (const [k, v] of Object.entries(finalRes.headers)) {
      if (k.toLowerCase() === 'set-cookie') {
        (Array.isArray(v) ? v : [v]).forEach(c => setCookies.push(c));
      } else {
        headersObj[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : v;
      }
    }

    res.json({
      ok: true,
      requestedUrl: url,
      finalUrl: current.toString(),
      https: current.protocol === 'https:',
      status: finalRes.statusCode,
      redirects: redirectChain,
      headers: headersObj,
      setCookies,
      scanTimeMs: Date.now() - started
    });
  } catch (err) {
    res.status(400).json({ ok: false, error: classifyError(err), scanTimeMs: Date.now() - started });
  }
});

app.get('/health', (_req, res) => res.json({ ok: true }));

app.listen(PORT, () => console.log(`Signal Audit backend listening on :${PORT}`));
