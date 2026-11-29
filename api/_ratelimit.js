'use strict';

const MAX_ATTEMPTS = Number.parseInt(process.env.LOGIN_MAX_ATTEMPTS, 10) || 10;
// Per-username cap is deliberately looser than the per-IP cap: shared NATs and
// the proxy hop make IP identity unreliable, but a username is always the target
// of the guess. Without it, rotating the client address buys unlimited attempts.
const MAX_USERNAME_ATTEMPTS = Number.parseInt(process.env.LOGIN_MAX_USERNAME_ATTEMPTS, 10) || 30;
const WINDOW_MIN = Number.parseInt(process.env.LOGIN_WINDOW_MINUTES, 10) || 15;
const WINDOW_MS = WINDOW_MIN * 60 * 1000;
// Usernames in app_users are short; an unbounded attacker-supplied string would
// otherwise be retained per-key in the Maps below for the whole process lifetime.
const MAX_USERNAME_LEN = 64;
const localAttempts = new Map();
const localUsernameAttempts = new Map();

function lockKey(username) {
  const key = String(username || '').trim().toLowerCase();
  return key.length > MAX_USERNAME_LEN ? '' : key;
}

function getClientIp(req) {
  return String(
    req.trustedClientIp || req.ip || req.socket?.remoteAddress || req.connection?.remoteAddress || 'unknown'
  );
}

function consumeLocalIpBudget(ip, now = Date.now()) {
  if (localAttempts.size > 1000) {
    for (const [key, entry] of localAttempts) if (now >= entry.resetAt) localAttempts.delete(key);
  }
  const current = localAttempts.get(ip);
  const entry = !current || now >= current.resetAt ? { count: 0, resetAt: now + WINDOW_MS } : current;
  const locked = entry.count >= MAX_ATTEMPTS;
  if (!locked) entry.count += 1;
  localAttempts.set(ip, entry);
  return { locked, remaining: Math.max(0, MAX_ATTEMPTS - entry.count) };
}

function consumeLocalUsernameBudget(username, now = Date.now()) {
  const key = lockKey(username);
  if (!key) return { locked: false, remaining: MAX_USERNAME_ATTEMPTS };
  if (localUsernameAttempts.size > 1000) {
    for (const [k, entry] of localUsernameAttempts) if (now >= entry.resetAt) localUsernameAttempts.delete(k);
  }
  const current = localUsernameAttempts.get(key);
  const entry = !current || now >= current.resetAt ? { count: 0, resetAt: now + WINDOW_MS } : current;
  const locked = entry.count >= MAX_USERNAME_ATTEMPTS;
  if (!locked) entry.count += 1;
  localUsernameAttempts.set(key, entry);
  return { locked, remaining: Math.max(0, MAX_USERNAME_ATTEMPTS - entry.count) };
}

async function checkLoginRateLimit(supabase, username, ip) {
  const local = consumeLocalIpBudget(ip);
  const byUser = consumeLocalUsernameBudget(username);
  if (local.locked || byUser.locked) return { locked: true, remaining: 0 };
  if (!supabase) return { locked: false, remaining: Math.min(local.remaining, byUser.remaining) };
  try {
    const sinceIso = new Date(Date.now() - WINDOW_MS).toISOString();
    const [byPair, byName] = await Promise.all([
      supabase
        .from('login_attempts')
        .select('id', { count: 'exact', head: true })
        .eq('username', username)
        .eq('ip', ip)
        .eq('success', false)
        .gt('attempted_at', sinceIso),
      supabase
        .from('login_attempts')
        .select('id', { count: 'exact', head: true })
        .eq('username', username)
        .eq('success', false)
        .gt('attempted_at', sinceIso),
    ]);
    // A hostile oversized username is not a real account: no DB fanout, no lock.
    if (!lockKey(username)) return { locked: false, remaining: Math.min(local.remaining, byUser.remaining) };
    if (byPair.error || byName.error) return { locked: false, remaining: Math.min(local.remaining, byUser.remaining) };
    const fails = byPair.count || 0;
    const failsByName = byName.count || 0;
    const locked = fails >= MAX_ATTEMPTS || failsByName >= MAX_USERNAME_ATTEMPTS;
    return {
      locked,
      remaining: Math.min(
        local.remaining,
        byUser.remaining,
        Math.max(0, MAX_ATTEMPTS - fails),
        Math.max(0, MAX_USERNAME_ATTEMPTS - failsByName)
      ),
    };
  } catch {
    return { locked: false, remaining: Math.min(local.remaining, byUser.remaining) };
  }
}

async function recordLoginAttempt(supabase, username, ip, success) {
  if (!supabase || !lockKey(username)) return;
  try {
    await supabase.from('login_attempts').insert({ username, ip, success: !!success });
  } catch {
    /* local IP budget remains active when persistence fails */
  }
}

function resetLocalRateLimitForTest() {
  localAttempts.clear();
}

module.exports = {
  getClientIp,
  checkLoginRateLimit,
  recordLoginAttempt,
  resetLocalRateLimitForTest,
  MAX_ATTEMPTS,
  WINDOW_MIN,
};
