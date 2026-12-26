const crypto = require('crypto');

const COOKIE_NAME = 'soc_session';

function b64urlEncode(buf) {
  return Buffer.from(buf)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function b64urlDecodeToBuffer(s) {
  const str = String(s || '').replace(/-/g, '+').replace(/_/g, '/');
  const pad = str.length % 4 === 0 ? 0 : 4 - (str.length % 4);
  const padded = str + '='.repeat(pad);
  return Buffer.from(padded, 'base64');
}

function timingSafeEqual(a, b) {
  const ab = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
}

function signHmacSha256(secret, msg) {
  return b64urlEncode(crypto.createHmac('sha256', secret).update(String(msg)).digest());
}

function parseCookies(req) {
  const raw = String(req.headers?.cookie || '');
  const out = {};
  raw.split(';').forEach((part) => {
    const i = part.indexOf('=');
    if (i < 0) return;
    const k = part.slice(0, i).trim();
    const v = part.slice(i + 1).trim();
    if (!k) return;
    try { out[k] = decodeURIComponent(v); } catch { /* malformed cookie entry: ignore */ }
  });
  return out;
}

function readCookie(req, name) {
  return parseCookies(req)[name];
}

function envBool(key, defaultValue) {
  const v = process.env[key];
  if (v == null || v === '') return defaultValue;
  return String(v).toLowerCase() === '1' || String(v).toLowerCase() === 'true' || String(v) === 'yes';
}

function positiveIntEnv(key, fallback) {
  const raw = process.env[key];
  if (raw == null || raw === '') return fallback;
  const n = Number.parseInt(String(raw), 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

function getSessionTtlSeconds() {
  return positiveIntEnv('SESSION_TTL_MINUTES', 120) * 60;
}

function getSessionRefreshWindowSeconds() {
  const ttl = getSessionTtlSeconds();
  return Math.min(ttl, Math.max(30, positiveIntEnv('SESSION_REFRESH_MINUTES', 30) * 60));
}

// Rolling refresh can extend a session forever. `abs` is set at login and never
// extended, so a stolen or long-lived cookie dies after this cap.
function getSessionAbsoluteSeconds() {
  return Math.max(3600, positiveIntEnv('SESSION_ABSOLUTE_HOURS', 24) * 3600);
}

function buildSetCookie(value, opts = {}) {
  const secure =
    opts.secure !== undefined ? !!opts.secure : envBool('COOKIE_SECURE', process.env.NODE_ENV === 'production');
  const maxAge = typeof opts.maxAge === 'number' ? Math.max(0, Math.floor(opts.maxAge)) : getSessionTtlSeconds();
  const sameSite = opts.sameSite || 'Lax';

  let s = `${COOKIE_NAME}=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=${sameSite}`;
  if (secure) s += '; Secure';
  if (maxAge > 0) s += `; Max-Age=${maxAge}`;
  return s;
}

function buildClearCookie() {
  // expire immediately
  return `${COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`;
}

function makeSessionToken(payload, secret, ttlSeconds) {
  const now = Math.floor(Date.now() / 1000);
  const ttl = typeof ttlSeconds === 'number' && ttlSeconds > 0 ? ttlSeconds : getSessionTtlSeconds();
  const inputExp = payload && typeof payload.exp === 'number' ? payload.exp : null;
  const inputAbs = payload && typeof payload.abs === 'number' ? payload.abs : null;
  const body = {
    ...payload,
    // Session version lets a stolen cookie be revoked before its 24h hard expiry
    // (logout-everywhere, password reset, suspected compromise). Compared against
    // app_users.session_version in revalidateRequestIdentity.
    ver: payload && Number.isFinite(payload.ver) ? payload.ver : 0,
    iat: now,
    exp: inputExp != null ? inputExp : now + ttl,
    abs: inputAbs != null ? inputAbs : now + getSessionAbsoluteSeconds(),
  };
  const json = JSON.stringify(body);
  const msg = b64urlEncode(json);
  const sig = signHmacSha256(secret, msg);
  return `${msg}.${sig}`;
}

function verifySessionToken(token, secret) {
  const t = String(token || '');
  const parts = t.split('.');
  if (parts.length !== 2) return { ok: false, error: 'bad_token' };
  const [msg, sig] = parts;
  const expected = signHmacSha256(secret, msg);
  if (!timingSafeEqual(expected, sig)) return { ok: false, error: 'bad_sig' };

  let payload;
  try {
    payload = JSON.parse(b64urlDecodeToBuffer(msg).toString('utf8'));
  } catch {
    return { ok: false, error: 'bad_payload' };
  }

  const now = Math.floor(Date.now() / 1000);
  const exp = payload && typeof payload.exp === 'number' ? payload.exp : null;
  if (exp != null && now > exp) return { ok: false, error: 'expired' };
  const abs = payload && typeof payload.abs === 'number' ? payload.abs : null;
  if (abs != null && now > abs) return { ok: false, error: 'expired' };

  return { ok: true, payload };
}

function getAuthSecret() {
  return process.env.APP_AUTH_SECRET || '';
}

function requireAuth(req, res) {
  if (req.authCurrent === true && req.auth) return true;
  const secret = getAuthSecret();
  if (!secret) {
    res.statusCode = 503;
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ error: 'Auth not configured (APP_AUTH_SECRET).' }));
    return false;
  }
  const token = readCookie(req, COOKIE_NAME);
  if (!token) {
    res.statusCode = 401;
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ error: 'Unauthorized' }));
    return false;
  }
  const v = verifySessionToken(token, secret);
  if (!v.ok) {
    res.statusCode = 401;
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Set-Cookie', buildClearCookie());
    res.end(JSON.stringify({ error: 'Session expired. Please sign in again.', reason: v.error }));
    return false;
  }
  req.auth = v.payload;

  const now = Math.floor(Date.now() / 1000);
  const exp = v.payload.exp || 0;
  const ttl = getSessionTtlSeconds();
  if (ttl > 0 && exp - now <= getSessionRefreshWindowSeconds()) {
    const refreshed = makeSessionToken(
      { userId: v.payload.userId, role: v.payload.role, username: v.payload.username, teamAccess: v.payload.teamAccess, abs: v.payload.abs, ver: v.payload.ver },
      secret,
      ttl
    );
    res.setHeader('Set-Cookie', buildSetCookie(refreshed, { maxAge: ttl }));
  }

  return true;
}

function requireRole(req, res, allowedRoles) {
  if (!requireAuth(req, res)) return false;
  if (!allowedRoles.includes(req.auth.role)) {
    res.statusCode = 403;
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ error: 'Forbidden' }));
    return false;
  }
  return true;
}

function normalizeTeamAccess(value) {
  if (!Array.isArray(value)) return [];
  return ['PAC', 'CHARLIE'].filter(team => value.some(item => String(item).trim().toUpperCase() === team));
}

function validateCurrentIdentity(tokenAuth, dbUser, allowedRoles) {
  if (!tokenAuth?.userId || !dbUser || dbUser.id !== tokenAuth.userId) return { ok: false, status: 401 };
  if (!allowedRoles.includes(dbUser.role)) return { ok: false, status: 403 };
  return {
    ok: true,
    auth: { userId: dbUser.id, role: dbUser.role, username: dbUser.username, teamAccess: normalizeTeamAccess(dbUser.team_access) },
  };
}

// API-key routes authenticate with Authorization: Bearer, not the session cookie,
// so the cookie revalidation wrapper must skip them. Keep this list to exactly
// the /api/v1 routes served by requireApiKey.
const API_KEY_ROUTES = ['/api/v1/scan', '/api/v1/verdict', '/api/v1/me'];

// Express matches routes case-insensitively, so /API/health reaches the same
// handler as /api/health. This compare used req.path verbatim, so a differently
// cased path fell through to "needs a cookie" and returned 401 (and every cased
// /api/v1/* variant demanded a session instead of accepting its API key).
function shouldRevalidateRoute(route) {
  const p = String(route || '').toLowerCase();
  if (API_KEY_ROUTES.includes(p)) return false;
  return !['/api/health', '/api/auth/login', '/api/auth/logout'].includes(p);
}

async function revalidateRequestIdentity(req, res, supabase) {
  if (!shouldRevalidateRoute(req.path)) return true;
  if (!requireAuth(req, res)) return false;
  const tokenExp = req.auth.exp || 0;
  const tokenAbs = req.auth.abs;
  // session_version is selected separately and tolerated as missing: a database
  // that has not run the security_rls_and_integrity migration must keep working
  // (treated as version 0), and the main select must not fail because of it.
  const { data, error } = await supabase
    .from('app_users')
    .select('id,username,role,team_access,session_version')
    .eq('id', req.auth.userId)
    .maybeSingle();
  if (error) {
    // Retry without the optional column when the migration has not been applied.
    if (/session_version/i.test(error.message || '')) {
      const retry = await supabase
        .from('app_users')
        .select('id,username,role,team_access')
        .eq('id', req.auth.userId)
        .maybeSingle();
      if (retry.error) {
        res.status(503).json({ error: 'Unable to validate current account.' });
        return false;
      }
      return finishIdentityRevalidation(req, res, retry.data, tokenExp, tokenAbs);
    }
    res.status(503).json({ error: 'Unable to validate current account.' });
    return false;
  }
  return finishIdentityRevalidation(req, res, data, tokenExp, tokenAbs);
}

function finishIdentityRevalidation(req, res, data, tokenExp, tokenAbs) {
  const result = validateCurrentIdentity(req.auth, data, ['admin', 'soc_lead', 'pac', 'charlie', 'l1', 'l2']);
  if (!result.ok) {
    res.setHeader('Set-Cookie', buildClearCookie());
    res.status(401).json({ error: 'Session account no longer exists.' });
    return false;
  }
  // Revocation: a bumped session_version invalidates every issued cookie for this
  // user. Missing column / null value reads as 0 so older databases still work.
  const currentVer = Number.isFinite(Number(data?.session_version)) ? Number(data.session_version) : 0;
  const tokenVer = Number.isFinite(Number(req.auth.ver)) ? Number(req.auth.ver) : 0;
  if (tokenVer !== currentVer) {
    res.setHeader('Set-Cookie', buildClearCookie());
    res.status(401).json({ error: 'Session expired. Please sign in again.', reason: 'revoked' });
    return false;
  }
  req.auth = result.auth;
  req.authCurrent = true;
  const ttl = getSessionTtlSeconds();
  const now = Math.floor(Date.now() / 1000);
  if (ttl > 0 && tokenExp - now <= getSessionRefreshWindowSeconds()) {
    const refreshed = makeSessionToken({ ...result.auth, abs: tokenAbs, ver: currentVer }, getAuthSecret(), ttl);
    res.setHeader('Set-Cookie', buildSetCookie(refreshed, { maxAge: ttl }));
  }
  return true;
}

async function requireCurrentRole(req, res, supabase, allowedRoles) {
  if (!requireAuth(req, res)) return false;
  if (req.authCurrent === true) {
    if (allowedRoles.includes(req.auth.role)) return true;
    res.status(403).json({ error: 'Forbidden' });
    return false;
  }
  const { data, error } = await supabase
    .from('app_users')
    .select('id,username,role,team_access')
    .eq('id', req.auth.userId)
    .maybeSingle();
  if (error) {
    res.status(503).json({ error: 'Unable to validate current account.' });
    return false;
  }
  const result = validateCurrentIdentity(req.auth, data, allowedRoles);
  if (!result.ok) {
    res.setHeader('Set-Cookie', buildClearCookie());
    res.status(result.status).json({ error: result.status === 401 ? 'Session account no longer exists.' : 'Forbidden' });
    return false;
  }
  req.auth = result.auth;
  return true;
}

async function readJsonBody(req) {
  if (req.body != null && typeof req.body === 'object' && !Buffer.isBuffer(req.body)) {
    return req.body;
  }
  // Non-JSON content types (multipart/urlencoded/text) are never parsed here:
  // express.json already skipped them, and buffering attacker-chosen encodings
  // bypassed the 512KB JSON cap. JSON routes fail closed instead.
  const ctype = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  if (ctype && ctype !== 'application/json') {
    const err = new Error('Unsupported content type');
    err.status = 415;
    throw err;
  }
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > 512 * 1024) {
        req.destroy(new Error('Body too large'));
        reject(new Error('Body too large'));
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch (e) {
        reject(e);
      }
    });
    req.on('error', reject);
  });
}

module.exports = {
  COOKIE_NAME,
  buildSetCookie,
  buildClearCookie,
  makeSessionToken,
  verifySessionToken,
  requireAuth,
  requireRole,
  requireCurrentRole,
  validateCurrentIdentity,
  shouldRevalidateRoute,
  API_KEY_ROUTES,
  revalidateRequestIdentity,
  readJsonBody,
  normalizeTeamAccess,
  getSessionTtlSeconds,
};

