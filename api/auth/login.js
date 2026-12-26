const bcrypt = require('bcryptjs');
const { buildSetCookie, makeSessionToken, readJsonBody, getSessionTtlSeconds } = require('../_auth');
const { getSupabase } = require('../_supabase');
const {
  getClientIp,
  checkLoginRateLimit,
  recordLoginAttempt,
} = require('../_ratelimit');
const { getRoleContext } = require('../_tenancy');

module.exports = async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') return res.status(200).end();
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  const secret = process.env.APP_AUTH_SECRET || '';
  if (!secret) {
    return res.status(503).json({ error: 'Auth not configured (APP_AUTH_SECRET).' });
  }

  let body = {};
  try {
    body = await readJsonBody(req);
  } catch {
    return res.status(400).json({ error: 'Invalid JSON body.' });
  }

  const username = body && typeof body.username === 'string' ? body.username.trim() : '';
  const password = body && typeof body.password === 'string' ? body.password : '';
  // app_users usernames are short; rejecting long input here keeps oversized
  // strings out of lockout keys, login_attempts rows and bcrypt work entirely.
  if (!username || !password || username.length > 64) {
    return res.status(400).json({ error: 'Missing username or password.' });
  }

  const supabase = getSupabase();
  if (!supabase) {
    return res.status(503).json({
      error: 'Supabase is not configured (SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY).',
    });
  }

  // ── Brute-force lockout (best-effort; fails open if table/Supabase missing) ──
  const ip = getClientIp(req);
  const { locked } = await checkLoginRateLimit(supabase, username, ip);
  if (locked) {
    return res.status(429).json({
      error: 'Too many failed login attempts. Try again later.',
    });
  }

  let { data: user, error } = await supabase
    .from('app_users')
    .select('id, username, password_hash, role, team_access, session_version')
    .eq('username', username)
    .single();

  // Keep older databases usable during the additive session-version rollout.
  if (error && /session_version/i.test(error.message || '')) {
    ({ data: user, error } = await supabase
      .from('app_users')
      .select('id, username, password_hash, role, team_access')
      .eq('username', username)
      .single());
  }
  if (error && error.code !== 'PGRST116') {
    return res.status(503).json({ error: 'Unable to validate current account.' });
  }

  // Always run bcrypt regardless of whether user exists to prevent timing-based enumeration
  const hashToCheck = user?.password_hash || '$2a$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234';
  const match = await bcrypt.compare(password, hashToCheck);

  if (!user || !match) {
    await recordLoginAttempt(supabase, username, ip, false);
    return res.status(401).json({ error: 'Invalid username or password.' });
  }

  await recordLoginAttempt(supabase, username, ip, true);

  // Honour SESSION_TTL_MINUTES: this used to hard-code 8h, so lowering the TTL
  // only affected the refresh path and never the cookie issued at login.
  const ttlSec = getSessionTtlSeconds();
  // `ver` must match app_users.session_version or the wrapper rejects the session
  // immediately (that is the revocation mechanism).
  const ver = Number.isFinite(Number(user.session_version)) ? Number(user.session_version) : 0;
  const token = makeSessionToken(
    { userId: user.id, role: user.role, username: user.username, teamAccess: user.team_access, ver },
    secret,
    ttlSec
  );

  res.setHeader('Set-Cookie', buildSetCookie(token, { maxAge: ttlSec }));
  return res.status(200).json({
    ok: true,
    role: user.role,
    username: user.username,
    teamAccess: user.team_access,
    ...getRoleContext(user.role, user.team_access),
    ttlMinutes: Math.round(ttlSec / 60),
  });
};
