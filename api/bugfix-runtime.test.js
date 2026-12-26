'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const bcrypt = require('bcryptjs');
const fs = require('node:fs');
const vm = require('node:vm');
const ts = require('typescript');
const { fakeRes } = require('./_testkit');

async function withModules(overrides, fn) {
  const saved = new Map();
  const env = { ...process.env };
  try {
    for (const [name, exports] of Object.entries(overrides)) {
      const id = require.resolve(name);
      saved.set(id, require.cache[id]);
      if (exports === null) delete require.cache[id];
      else require.cache[id] = { id, filename: id, loaded: true, exports };
    }
    return await fn();
  } finally {
    process.env = env;
    for (const [id, module] of saved) {
      if (module) require.cache[id] = module;
      else delete require.cache[id];
    }
  }
}

function vtEnv(limit) {
  for (const name of Object.keys(process.env)) if (/^VT_API_KEY(?:_\d+)?$/.test(name)) delete process.env[name];
  process.env.VT_API_KEY = 'test-vt-key-1';
  process.env.VT_API_KEY_2 = 'test-vt-key-2';
  process.env.VT_DAILY_QUOTA_TOTAL = String(limit);
  delete process.env.VT_KEY_STATE_FILE;
}

test('correlation charges each VT attempt and stops failover at the daily pool limit', async () => {
  let calls = 0;
  await withModules({
    './_vtkeys': null, './plugins/virustotal': null,
    './_supabase': { getSupabase: () => null },
    './_http': { httpGet: async () => { calls++; return { status: 401, data: { error: { code: 'WrongCredentialsError' } } }; } },
  }, async () => {
    vtEnv(1);
    const { VirusTotalPlugin } = require('./plugins/virustotal');
    const result = await new VirusTotalPlugin().check('example.com', 'domain');
    assert.equal(calls, 1);
    assert.match(result.error, /daily.*quota.*exhausted/i);
    assert.equal(require('./_vtkeys').getVtPoolUsage().used, 1);
    await new VirusTotalPlugin().check('other.example.com', 'domain');
    assert.equal(calls, 1, 'exhausted pool must not make another request');
  });
});

test('provider credentials failure returns 503 and does not sign the application user out', async () => {
  await withModules({
    './vt': null, './_vtkeys': null,
    './_supabase': { getSupabase: () => null },
    './_auth': { requireAuth: () => true },
    './_scan-budget': { consumeScanBudget: () => true },
    './_ipscans': { logIpScan: async () => {} },
    './_usage': { logApiUsage: async () => {} },
    './_http': { httpGet: async () => ({ status: 401, data: { error: { code: 'WrongCredentialsError' } } }) },
  }, async () => {
    vtEnv(20);
    const res = fakeRes();
    await require('./vt')({ method: 'GET', query: { ioc: 'example.com' } }, res);
    assert.equal(res.statusCode, 503);
    assert.equal(res.body.error.code, 'VT_CREDENTIALS_INVALID');
    let logouts = 0;
    const module = { exports: {} };
    const code = ts.transpileModule(fs.readFileSync(require.resolve('../src/lib/api.ts'), 'utf8'), { compilerOptions: { module: ts.ModuleKind.CommonJS } }).outputText;
    vm.runInNewContext(code, { module, exports: module.exports, fetch: async () => ({ ok: false, status: res.statusCode, json: async () => res.body, headers: { get: () => null } }) });
    module.exports.setUnauthorizedHandler(() => logouts++);
    await assert.rejects(module.exports.api.scan.vt('example.com'), { status: 503 });
    assert.equal(logouts, 0);
  });
});

test('legacy login retries without session_version, honors a 15-minute TTL, and distinguishes DB outages', async () => {
  const user = { id: 'u1', username: 'alice', role: 'l1', team_access: [], password_hash: bcrypt.hashSync('test-password', 4) };
  let outage = false;
  const columns = [];
  const db = { from: () => ({
    select(value) { this.columns = value; columns.push(value); return this; }, eq() { return this; },
    async single() {
      if (outage) return { data: null, error: { code: '08006', message: 'Database unavailable' } };
      return this.columns.includes('session_version')
        ? { data: null, error: { code: '42703', message: 'column session_version does not exist' } }
        : { data: user, error: null };
    },
  }) };
  await withModules({
    './auth/login': null,
    './_supabase': { getSupabase: () => db },
    './_ratelimit': { getClientIp: () => '127.0.0.1', checkLoginRateLimit: async () => ({ locked: false }), recordLoginAttempt: async () => {} },
  }, async () => {
    process.env.APP_AUTH_SECRET = 'local-login-test-secret';
    process.env.SESSION_TTL_MINUTES = '15';
    const request = { method: 'POST', headers: {}, body: { username: 'alice', password: 'test-password' } };
    const handler = require('./auth/login');
    const res = fakeRes();
    await handler(request, res);
    assert.equal(res.statusCode, 200);
    assert.equal(res.body.ttlMinutes, 15);
    assert.match(res.headers['set-cookie'], /Max-Age=900/);
    assert.equal(columns.length, 2);
    outage = true;
    const failed = fakeRes();
    await handler(request, failed);
    assert.equal(failed.statusCode, 503);
  });
});

test('rolling refresh preserves the version issued after a password reset', () => {
  const env = process.env.APP_AUTH_SECRET;
  process.env.APP_AUTH_SECRET = 'local-refresh-test-secret';
  try {
    const { requireAuth, makeSessionToken, verifySessionToken } = require('./_auth');
    const token = makeSessionToken({ userId: 'u1', ver: 3, exp: Math.floor(Date.now() / 1000) + 5 }, process.env.APP_AUTH_SECRET);
    const res = fakeRes();
    assert.equal(requireAuth({ headers: { cookie: `soc_session=${token}` } }, res), true);
    const refreshed = decodeURIComponent(res.headers['set-cookie'].split(';')[0].slice('soc_session='.length));
    assert.equal(verifySessionToken(refreshed, process.env.APP_AUTH_SECRET).payload.ver, 3);
  } finally {
    if (env === undefined) delete process.env.APP_AUTH_SECRET;
    else process.env.APP_AUTH_SECRET = env;
  }
});
