'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { fakeRes } = require('./_testkit');

// Real handler, isolated provider/DB/webhook boundaries: no credentials or network.
const paths = ['./plugins', './_supabase', './_auth', './_usage', './_scan-budget', './_http', './correlate'].map(require.resolve);
const originals = new Map(paths.map(p => [p, require.cache[p]]));
const put = (index, exports) => { const p = paths[index]; require.cache[p] = { id: p, filename: p, loaded: true, exports }; };

test('handler runs every configured IP TI source, persists v7, and alerts on raw 50+', async () => {
  let rows;
  let saved;
  let called;
  const alerts = [];
  const services = [];
  const supabase = { from(table) {
    const chain = {
      select: () => chain, eq: () => chain,
      maybeSingle: async () => ({ data: table === 'user_webhooks' ? { enabled: true, webhook_url: 'https://hooks.example.test/alert' } : { scan_count: 1 }, error: null }),
      update(payload) { saved = payload; return chain; },
      upsert(payload, options) { saved = payload; assert.deepEqual(options, { onConflict: 'ip' }); return chain; },
      then: (resolve, reject) => Promise.resolve({ error: null }).then(resolve, reject),
    };
    return chain;
  } };
  put(0, { PLUGINS: [], getPluginTimeout: () => 100, getAvailablePlugins: () => rows.map(row => ({ name: row.source, check: async () => { called.push(row.source); return row; } })) });
  put(1, { getSupabase: () => supabase });
  put(2, { requireAuth: () => true });
  put(3, { logApiUsage: async (_req, entries) => services.push(...entries) });
  put(4, { consumeScanBudget: () => true });
  put(5, { withTimeout: promise => promise, httpPost: async (_url, body) => { alerts.push(body); return { status: 200 }; } });
  // Destination validation is independently covered; prevent DNS/webhook traffic here.
  const securityPath = require.resolve('./_webhook-security');
  const savedSecurity = require.cache[securityPath];
  require.cache[securityPath] = { id: securityPath, filename: securityPath, loaded: true, exports: { assertSafeWebhookDestination: async url => ({ url, lookup: () => {} }) } };
  delete require.cache[paths[6]];
  const handler = require('./correlate');
  try {
    for (const available of [false, true]) {
      for (const [raw, verdict] of [[0, 'CLEAN'], [1, 'CLEAN'], [14, 'CLEAN'], [15, 'CLEAN'], [16, 'LOW RISK'], [34, 'LOW RISK'], [35, 'SUSPICIOUS'], [49, 'SUSPICIOUS'], [50, 'MALICIOUS'], [51, 'MALICIOUS'], [100, 'MALICIOUS']]) {
        rows = [
          available ? { source: 'VirusTotal', verdict: 'clean', weight: 0.3, meta: { Harmless: 40, 'Total Engines': 70 } } : { source: 'VirusTotal', error: 'HTTP 429' },
          { source: 'AbuseIPDB', score: raw, weight: 0.2, keyPrefix: 'offline-prefix', verdict: raw >= 50 ? 'malicious' : raw >= 35 ? 'suspicious' : raw > 15 ? 'lowrisk' : 'clean', meta: { 'Total Reports': 5000 } },
          { source: 'AlienVault OTX', verdict: 'clean', score: 0, weight: 0.15 },
          { source: 'Abuse.ch', verdict: 'clean', score: 0, weight: 0.2 },
          { source: 'Enrichment', meta: { Org: 'DigitalOcean' } },
        ];
        called = [];
        const before = alerts.length;
        const res = fakeRes();
        await handler({ method: 'GET', query: { ioc: `203.0.113.${raw + (available ? 101 : 1)}`, refresh: '1' }, auth: { userId: 'fixture' } }, res);
        await new Promise(resolve => setImmediate(resolve));
        assert.equal(res.statusCode, 200);
        assert.equal(res.body.verdict, verdict);
        assert.equal(res.body.scoring.version, 7);
        assert.deepEqual(called, rows.map(row => row.source));
        assert.equal(res.body.sources.length, rows.length);
        assert.equal(res.body.sources.some(s => 'keyPrefix' in s), false);
        assert.equal(res.body.sources[0].error, available ? undefined : 'HTTP 429');
        assert.deepEqual(saved.corr_payload, res.body);
        assert.equal(saved.corr_confidence, res.body.confidence);
        assert.equal(alerts.length - before, raw >= 50 ? 1 : 0);
      }
    }
    assert.ok(services.some(s => s.service === 'AbuseIPDB'));
    assert.ok(services.some(s => s.service === 'Abuse.ch'));
  } finally {
    for (const [p, entry] of originals) { if (entry) require.cache[p] = entry; else delete require.cache[p]; }
    if (savedSecurity) require.cache[securityPath] = savedSecurity; else delete require.cache[securityPath];
  }
});
