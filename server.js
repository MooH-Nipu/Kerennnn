'use strict';
const express = require('express');
const compression = require('compression');
const path = require('path');
const { resolveTrustedClientIp } = require('./api/_clientip');

const app = express();
// Express advertises its own version on every response; no reason to help.
app.disable('x-powered-by');
const PORT = process.env.PORT || 3000;
// Only loopback reverse proxy may supply X-Forwarded-For; direct clients cannot spoof req.ip.
app.set('trust proxy', 'loopback');
app.use((req, _res, next) => {
  // CF-Connecting-IP is authoritative only from a loopback/private proxy peer.
  req.trustedClientIp = resolveTrustedClientIp({
    peer: req.socket?.remoteAddress,
    header: req.headers['cf-connecting-ip'],
    fallback: req.ip,
  });
  next();
});

// Security headers for the Docker deployment.
// CSP is tuned for this Vite SPA: bundled self-hosted JS, inline style attributes
// from React, and Google Fonts. All API calls are same-origin (connect-src 'self').
const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data: https://urlscan.io",
  "connect-src 'self'",
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "object-src 'none'",
].join('; ');

app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('Content-Security-Policy', CSP);
  next();
});

app.use(compression());

// In-memory per-IP rate limiter (100 req/min per IP, 200 burst)
const rateLimitStore = new Map();
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX = 100;
app.use('/api/', (req, res, next) => {
  // Dashboard and admin reads must never be served from browser/CDN cache.
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  const ip = req.trustedClientIp || req.socket?.remoteAddress || 'unknown';
  const now = Date.now();
  const entry = rateLimitStore.get(ip) || { count: 0, reset: now + RATE_LIMIT_WINDOW_MS };
  if (now > entry.reset) { entry.count = 0; entry.reset = now + RATE_LIMIT_WINDOW_MS; }
  entry.count++;
  rateLimitStore.set(ip, entry);
  res.setHeader('X-RateLimit-Limit', RATE_LIMIT_MAX);
  res.setHeader('X-RateLimit-Remaining', Math.max(0, RATE_LIMIT_MAX - entry.count));
  res.setHeader('X-RateLimit-Reset', Math.ceil(entry.reset / 1000));
  if (entry.count > RATE_LIMIT_MAX) {
    return res.status(429).json({ error: 'Too many requests. Try again later.' });
  }
  // Cleanup old entries every 5 min
  if (Math.random() < 0.01) {
    for (const [k, v] of rateLimitStore) { if (now > v.reset) rateLimitStore.delete(k); }
  }
  next();
});

// JSON body parsing — skip multipart so busboy handlers read the raw stream directly.
// 512kb is ample: the largest legitimate JSON body is a bulk IOC preview. This was
// 10mb, and because it ran before the rate limiter, every unauthenticated request
// could force the server to buffer and parse 10MB before being throttled.
// Multipart is ALSO capped at the edge: JSON routes reject it in readJsonBody, and
// without a ceiling here a Content-Type swap turned every pre-auth route into a
// buffer-up-to-4MB request. Busboy handlers that need more re-parse from the stream.
const MULTIPART_MAX_BYTES = 4 * 1024 * 1024;
app.use((req, res, next) => {
  if (req.is('multipart/form-data')) {
    const len = Number.parseInt(req.headers['content-length'], 10);
    if (Number.isFinite(len) && len > MULTIPART_MAX_BYTES) {
      return res.status(413).json({ error: 'Request body too large.' });
    }
    let seen = 0;
    req.on('data', (c) => {
      seen += c.length;
      if (seen > MULTIPART_MAX_BYTES) req.destroy(new Error('Multipart body too large'));
    });
    return next();
  }
  express.json({ limit: '512kb' })(req, res, next);
});

// API routes
const { revalidateRequestIdentity } = require('./api/_auth');
const { getSupabase } = require('./api/_supabase');
const { ROUTES: routes } = require('./api/_routes');
const identitySupabase = getSupabase();

for (const [route, handler] of routes) {
  app.all(route, async (req, res) => {
    const unsupportedTeamFilterMethod = route === '/api/v1/team-filter' && !['GET', 'POST', 'DELETE', 'OPTIONS'].includes(req.method);
    const needsIdentity = req.method !== 'OPTIONS' && !unsupportedTeamFilterMethod;
    // Contain handler failures. Without this an async throw becomes an unhandled
    // rejection, and Node exits the process on those: one bad request would kill
    // the API. The client gets a generic message; the cause stays in the log.
    try {
      if (needsIdentity && !identitySupabase && !['/api/health', '/api/auth/login', '/api/auth/logout'].includes(route)) {
        return res.status(503).json({ error: 'Unable to validate current account.' });
      }
      if (needsIdentity && identitySupabase && !await revalidateRequestIdentity(req, res, identitySupabase)) return;
      return await handler(req, res);
    } catch (error) {
      console.error(`[${req.method} ${route}] unhandled:`, error);
      if (res.headersSent) return res.end();
      return res.status(500).json({ error: 'Internal server error.', code: 'INTERNAL' });
    }
  });
}

// Unknown API paths must never fall through to the SPA shell — an API client
// that typos a path needs a JSON 404, not index.html with a 200.
app.use('/api', (_req, res) => {
  res.status(404).json({ error: { code: 'NOT_FOUND', message: 'Unknown API route.' } });
});

// Static frontend
const dist = path.join(__dirname, 'dist');
app.use(express.static(dist, {
  setHeaders(res, filePath) {
    if (filePath.includes(`${path.sep}assets${path.sep}`)) {
      res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
    } else if (filePath.includes(`${path.sep}fonts${path.sep}`)) {
      res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
    } else if (filePath.endsWith('.html')) {
      res.setHeader('Cache-Control', 'no-cache');
    } else {
      res.setHeader('Cache-Control', 'public, max-age=86400');
    }
  },
}));

// SPA fallback — let React Router handle all non-API paths
app.get('*', (_req, res) => {
  res.setHeader('Cache-Control', 'no-cache');
  res.sendFile(path.join(dist, 'index.html'));
});

// Last-resort guard. Node kills the process on an unhandled rejection, and a
// single stray promise would take the whole API down; log and keep serving
// instead. The per-route try/catch is the primary containment.
process.on('unhandledRejection', (reason) => {
  console.error('[server] unhandledRejection:', reason);
});
process.on('uncaughtException', (error) => {
  console.error('[server] uncaughtException:', error);
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`[server] listening on :${PORT}`);
});
