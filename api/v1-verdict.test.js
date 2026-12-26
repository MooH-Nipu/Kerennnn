const test = require('node:test');
const assert = require('node:assert/strict');
const { generateApiKey } = require('./_apikeys');
const { fakeReq, fakeRes } = require('./_testkit');

const key = generateApiKey().key;
const cachedRow = {
  ip: '8.8.8.8',
  vt_verdict: 'malicious',
  vt_stats: { malicious: 9 },
  vt_payload: { last_analysis_stats: { malicious: 9, suspicious: 2, undetected: 60 }, country: 'NL' },
  corr_confidence: 78,
  corr_payload: { confidence: 78, verdict: 'MALICIOUS', scoring: { version: 7 }, correlatedAt: new Date().toISOString(), sources: [{ source: 'VirusTotal', verdict: 'malicious', score: 78 }], riskFactors: [] },
  last_scanned_at: new Date().toISOString(),
};

function install(row, { scopes = ['ioc:read'], allowed_types = ['ip'] } = {}) {
  const sbPath = require.resolve('./_supabase');
  require.cache[sbPath] = { id: sbPath, filename: sbPath, loaded: true, exports: { getSupabase: () => ({
    from(table) {
      const data = table === 'api_keys'
        ? { id: 'k1', user_id: 'u1', username: 'apang', key_prefix: 'krn_00000000', scopes, allowed_types, enabled: true, revoked_at: null }
        : (table === 'app_users' ? { id: 'u1', username: 'apang', role: 'l2', team_access: ['PAC'] } : row);
      const b = {
        select: () => b, eq: () => b, is: () => b, update: () => b,
        maybeSingle: async () => ({ data, error: null }),
        then: (ok, no) => Promise.resolve({ data: null, error: null }).then(ok, no),
      };
      return b;
    },
  }) } };
  delete require.cache[require.resolve('./v1/verdict')];
  return require('./v1/verdict');
}

function req() {
  return fakeReq({ query: { ioc: '8.8.8.8' }, headers: { authorization: `Bearer ${key}` } });
}

test('returns the cached verdict without spending quota', async () => {
  const handler = install(cachedRow);
  const res = fakeRes();
  await handler(req(), res);
  assert.equal(res.statusCode, 200);
  assert.equal(res.body.verdict, 'MALICIOUS');
  assert.equal(res.body.vt.verdict, 'MALICIOUS');
  assert.equal(res.body.fresh, true);
  assert.equal(res.body.sources.length, 1);
});

test('old scoring cache is stale and UNKNOWN, with raw evidence retained', async () => {
  for (const version of [undefined, 3, 4, 5]) {
    const row = { ...cachedRow, corr_payload: { ...cachedRow.corr_payload, scoring: { version } } };
    const res = fakeRes();
    await install(row)(req(), res);
    assert.equal(res.body.verdict, 'UNKNOWN');
    assert.equal(res.body.fresh, false);
    assert.equal(res.body.confidence, 78);
    assert.equal(res.body.sources.length, 1);
  }
});

test('current partial TI matches fresh scan verdict but is not a complete cache', async () => {
  for (const [raw, verdict, confidence] of [[0, 'CLEAN', 0], [1, 'CLEAN', 1], [14, 'CLEAN', 14], [15, 'CLEAN', 14], [16, 'LOW RISK', 15], [34, 'LOW RISK', 39], [35, 'SUSPICIOUS', 40], [49, 'SUSPICIOUS', 69], [50, 'MALICIOUS', 70], [51, 'MALICIOUS', 70], [100, 'MALICIOUS', 90]]) {
    const sources = [{ source: 'VirusTotal', error: 'HTTP 429' }, { source: 'AbuseIPDB', score: raw, verdict: raw >= 50 ? 'malicious' : raw >= 35 ? 'suspicious' : raw > 15 ? 'lowrisk' : 'clean' }];
    const row = { ...cachedRow, vt_verdict: null, vt_payload: {}, vt_stats: {}, corr_payload: { ...cachedRow.corr_payload, verdict, confidence, sources } };
    const res = fakeRes();
    await install(row)(req(), res);
    assert.equal(res.body.verdict, verdict);
    assert.equal(res.body.fresh, false);
    assert.equal(res.body.confidence, confidence);
    assert.deepEqual(res.body.sources, sources);
  }
});

test('correlation freshness uses its own observation time, not a fresh VT timestamp', async () => {
  const res = fakeRes();
  await install({ ...cachedRow, vt_verdict: 'clean', corr_payload: { ...cachedRow.corr_payload, correlatedAt: new Date(Date.now() - 2 * 3_600_000).toISOString() } })(req(), res);
  assert.equal(res.body.fresh, false);
});

test('404 when the IOC was never cached', async () => {
  const handler = install(null);
  const res = fakeRes();
  await handler(req(), res);
  assert.equal(res.statusCode, 404);
  assert.equal(res.body.error.code, 'NOT_CACHED');
});

test('403 when the key has no ioc:read scope', async () => {
  const handler = install(cachedRow, { scopes: ['ioc:scan'] });
  const res = fakeRes();
  await handler(req(), res);
  assert.equal(res.statusCode, 403);
  assert.equal(res.body.error.code, 'SCOPE_NOT_ALLOWED');
});

test('400 for an unrecognized IOC', async () => {
  const handler = install(cachedRow);
  const res = fakeRes();
  await handler(fakeReq({ query: { ioc: 'not-an-ioc' }, headers: { authorization: `Bearer ${key}` } }), res);
  assert.equal(res.statusCode, 400);
  assert.equal(res.body.error.code, 'INVALID_IOC');
});
