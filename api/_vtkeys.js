'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

/** Round-robin cursor — persists for the lifetime of a warm server instance. */
let rrIndex = 0;

/**
 * Per-key cooldown: maps key → Unix timestamp (ms) after which it is usable again.
 * Set by markVtKeyRateLimited() when a key returns 429. Checked by getVtKeysForRequest()
 * so the next request skips cooling-down keys instead of burning an attempt on them.
 */
const keyCooldownUntil = new Map();
const keyQuotaResetAt = new Map();

// Daily pool counter. VT_DAILY_QUOTA_TOTAL was previously only *reported* by
// /api/admin/vt-quota; nothing enforced it, so the paid pool could be drained to
// zero before anyone noticed. Counter is keyed by UTC day and persisted alongside
// cooldown state so a restart does not hand out a fresh pool.
let poolUsed = { day: '', used: 0 };

function utcDayKey(date = new Date()) {
  return date.toISOString().slice(0, 10);
}

function vtPoolLimit() {
  const raw = Number.parseInt(process.env.VT_DAILY_QUOTA_TOTAL, 10);
  return Number.isFinite(raw) && raw > 0 ? raw : 0;
}

/** True when the shared daily pool still has room. Unlimited when unset. */
function hasVtDailyBudget() {
  const limit = vtPoolLimit();
  if (!limit) return true;
  syncState();
  if (poolUsed.day !== utcDayKey()) return true;
  return poolUsed.used < limit;
}

/** Count one outbound VT call against the shared pool. */
function consumeVtDailyBudget() {
  const limit = vtPoolLimit();
  if (!limit) return;
  const day = utcDayKey();
  if (poolUsed.day !== day) poolUsed = { day, used: 0 };
  poolUsed.used += 1;
  saveState();
}

function getVtPoolUsage() {
  syncState();
  const day = utcDayKey();
  const used = poolUsed.day === day ? poolUsed.used : 0;
  return { day, used, limit: vtPoolLimit() };
}

const VT_RATE_LIMIT_COOLDOWN_MS = 61_000; // 1s buffer over VT's 60s window

/** ponytail: VT daily quota assumed to reset 00:00 UTC; if a key reports a
 * different period the only cost is one probe after the assumed reset. */
function nextUtcMidnight() {
  const d = new Date();
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1);
}

function keyId(key) {
  return crypto.createHash('sha256').update(String(key)).digest('hex');
}

function stateFile() {
  return process.env.VT_KEY_STATE_FILE || '';
}

// syncState() used to read+parse the state file on every predicate call, and
// getVtKeysForRequest() calls two predicates per key: 4 keys meant 12 blocking
// readFileSync calls per request. Cache the parsed state and only re-read when the
// file's mtime/size changes. The stat itself is cached for a second: cooldown state
// does not need sub-second precision, and the stamp was the remaining syscall cost.
const STATE_STAT_TTL_MS = 1000;
let stateCache = { stamp: '', checkedAt: 0 };

function readStamp(file) {
  try {
    const st = fs.statSync(file);
    return `${st.mtimeMs}:${st.size}`;
  } catch {
    return '';
  }
}

function syncState() {
  const file = stateFile();
  if (!file) return;
  const now = Date.now();
  if (now - stateCache.checkedAt < STATE_STAT_TTL_MS) return;
  stateCache.checkedAt = now;
  const stamp = readStamp(file);
  if (stamp === stateCache.stamp) return;
  try {
    const state = JSON.parse(fs.readFileSync(file, 'utf8'));
    keyCooldownUntil.clear();
    keyQuotaResetAt.clear();
    for (const [id, until] of Object.entries(state.cooldown || {})) keyCooldownUntil.set(id, Number(until));
    for (const [id, until] of Object.entries(state.quota || {})) keyQuotaResetAt.set(id, until === null ? nextUtcMidnight() : Number(until));
    // Daily pool counter survives restarts; see consumeVtDailyBudget().
    const pool = state.pool || null;
    if (pool && typeof pool.day === 'string' && Number.isFinite(Number(pool.used))) {
      poolUsed = { day: pool.day, used: Number(pool.used) };
    }
    stateCache.stamp = stamp;
  } catch (error) {
    if (error.code !== 'ENOENT') console.warn('[vt-keys] cannot read state:', error.message);
    // Missing file is a valid empty state; remember it so we do not re-stat storm.
    if (error.code === 'ENOENT') stateCache.stamp = stamp;
  }
}

function saveState() {
  const file = stateFile();
  if (!file) return;
  try {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const temp = `${file}.${process.pid}.tmp`;
    fs.writeFileSync(temp, JSON.stringify({
      cooldown: Object.fromEntries(keyCooldownUntil),
      quota: Object.fromEntries(keyQuotaResetAt),
      pool: poolUsed,
    }), { mode: 0o600 });
    fs.renameSync(temp, file);
    // Our own write changes the stamp; keep the cache in sync so the next
    // syncState() does not re-read the file we just wrote.
    stateCache.stamp = readStamp(file);
    stateCache.checkedAt = Date.now();
  } catch (error) {
    console.warn('[vt-keys] cannot save state:', error.message);
  }
}

function normalizeKey(key) {
  return typeof key === 'string' ? key.trim() : '';
}

/**
 * Collects unique VirusTotal API keys from the environment.
 * VT_API_KEY plus any numbered VT_API_KEY_N entries (trimmed, deduped).
 */
function getVtKeys() {
  const seen = new Set();
  const keys = [];
  const add = (raw) => {
    const k = normalizeKey(raw);
    if (k && !seen.has(k)) {
      seen.add(k);
      keys.push(k);
    }
  };
  add(process.env.VT_API_KEY);
  Object.keys(process.env)
    .map((name) => ({ name, match: /^VT_API_KEY_(\d+)$/.exec(name) }))
    .filter(({ match }) => match && Number(match[1]) >= 2)
    .sort((a, b) => Number(a.match[1]) - Number(b.match[1]))
    .forEach(({ name }) => add(process.env[name]));
  return keys;
}

/** Mark a key as rate-limited; it will be skipped for cooldownMs (default 61s). */
function markVtKeyRateLimited(key, cooldownMs = VT_RATE_LIMIT_COOLDOWN_MS) {
  if (!key) return;
  syncState();
  keyCooldownUntil.set(keyId(key), Date.now() + cooldownMs);
  saveState();
}

/** True if this key is still in its rate-limit cooldown window. */
function isVtKeyCoolingDown(key) {
  syncState();
  const id = keyId(key);
  const until = keyCooldownUntil.get(id);
  if (!until) return false;
  if (Date.now() >= until) {
    keyCooldownUntil.delete(id);
    saveState();
    return false;
  }
  return true;
}

/** QuotaExceededError is not a minute throttle; keep the key out until a known reset. */
function markVtKeyQuotaExceeded(key, resetAt = null) {
  if (!key) return;
  syncState();
  keyQuotaResetAt.set(keyId(key), resetAt === null ? nextUtcMidnight() : Number(resetAt));
  saveState();
}

function getVtKeyQuotaResetAt(key) {
  syncState();
  const id = keyId(key);
  const resetAt = keyQuotaResetAt.get(id);
  if (!keyQuotaResetAt.has(id)) return null;
  if (resetAt !== null && Date.now() >= resetAt) {
    keyQuotaResetAt.delete(id);
    saveState();
    return null;
  }
  return resetAt;
}

function isVtKeyQuotaExceeded(key) {
  syncState();
  const id = keyId(key);
  getVtKeyQuotaResetAt(key);
  return keyQuotaResetAt.has(id);
}

/**
 * Keys for one outbound VT request, rotated so concurrent scans spread load.
 * Keys with exhausted quota are excluded until reset. Temporarily cooling keys
 * are skipped while another candidate is available.
 */
function getVtKeysForRequest() {
  const keys = getVtKeys().filter(k => !isVtKeyQuotaExceeded(k) && !isVtKeyCoolingDown(k));
  if (keys.length <= 1) return keys;

  const start = rrIndex % keys.length;
  rrIndex = (rrIndex + 1) % keys.length;
  return keys.slice(start).concat(keys.slice(0, start));
}

/** How many keys are currently available (not in cooldown). */
function getVtAvailableKeyCount() {
  return getVtKeys().filter(k => !isVtKeyCoolingDown(k) && !isVtKeyQuotaExceeded(k)).length;
}

function getNextVtQuotaResetAt() {
  const resets = getVtKeys().map(getVtKeyQuotaResetAt).filter(Boolean);
  return resets.length ? Math.min(...resets) : null;
}

function getNextVtCooldownAt() {
  syncState();
  const now = Date.now();
  const resets = getVtKeys().map(key => keyCooldownUntil.get(keyId(key))).filter(until => until > now);
  return resets.length ? Math.min(...resets) : null;
}

function vtErrorCode(data) {
  return data?.error?.code || '';
}

function isVtQuotaExceeded(_status, data) {
  return vtErrorCode(data) === 'QuotaExceededError';
}

function isVtTemporaryRateLimit(status, data) {
  if (isVtQuotaExceeded(status, data)) return false;
  return status === 429 || vtErrorCode(data) === 'TooManyRequestsError';
}

/** Daily/minute/monthly quota or per-minute burst limit (VT error codes). */
function isVtRateLimited(status, data) {
  return isVtQuotaExceeded(status, data) || isVtTemporaryRateLimit(status, data);
}

/** Invalid/inactive key — try the next configured key. */
function isVtBadKey(status, data) {
  const code = vtErrorCode(data);
  return (
    status === 401 ||
    code === 'WrongCredentialsError' ||
    code === 'AuthenticationRequiredError' ||
    code === 'UserNotActiveError'
  );
}

function shouldTryNextVtKey(status, data) {
  return isVtRateLimited(status, data) || isVtBadKey(status, data);
}

module.exports = {
  getVtKeys,
  getVtKeysForRequest,
  getVtAvailableKeyCount,
  getNextVtQuotaResetAt,
  getNextVtCooldownAt,
  markVtKeyRateLimited,
  markVtKeyQuotaExceeded,
  hasVtDailyBudget,
  consumeVtDailyBudget,
  getVtPoolUsage,
  isVtKeyCoolingDown,
  isVtKeyQuotaExceeded,
  getVtKeyQuotaResetAt,
  isVtQuotaExceeded,
  isVtTemporaryRateLimit,
  isVtRateLimited,
  isVtBadKey,
  shouldTryNextVtKey,
};
