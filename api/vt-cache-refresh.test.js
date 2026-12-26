'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { fakeRes } = require('./_testkit');

async function scenario({ ioc = '8.8.8.8', existing = true, concurrent = false, correlateFirst = true, correlationOnly = false }) {
  const type = /^\d+\./.test(ioc) ? 'ip' : 'domain';
  const tableName = type === 'ip' ? 'vt_ip_cache' : 'vt_ioc_cache';
  let row = existing ? {
    id: 'row-1', ip: ioc, ioc, ioc_type: type, scan_count: 3,
    vt_verdict: 'clean', vt_payload: { last_analysis_stats: { harmless: 90 } },
    first_scanned_at: new Date(Date.now() - 7200000).toISOString(),
    last_scanned_at: new Date(Date.now() - 7200000).toISOString(),
    corr_payload: { correlatedAt: new Date(Date.now() - 7200000).toISOString() }, corr_confidence: 0,
  } : null;
  if (correlationOnly) {
    row.vt_payload = {};
    row.last_scanned_at = new Date().toISOString();
    row.vt_verdict = null;
  }
  const db = { from(table) {
    assert.equal(table, tableName);
    let action = 'select'; let payload; let predicate;
    function execute() {
      if (action === 'upsert') row = { id: 'row-1', scan_count: 0, ...row, ...payload };
      if (action === 'update' && row) {
        if (!predicate || !row.corr_payload?.correlatedAt || row.corr_payload.correlatedAt < predicate.split('.lt.')[1]) Object.assign(row, payload);
      }
      return { data: row && { ...row }, error: null };
    }
    const q = {
      select() { return q; }, eq() { return q; }, lt() { return q; },
      or(value) { assert.match(value, /^corr_payload->>correlatedAt\.is\.null,corr_payload->>correlatedAt\.lt\./); predicate = value; return q; },
      delete() { action = 'delete'; return q; },
      update(value) { action = 'update'; payload = value; return q; },
      upsert(value) { action = 'upsert'; payload = value; return q; },
      maybeSingle: async () => execute(),
      then: (resolve, reject) => Promise.resolve(execute()).then(resolve, reject),
    };
    return q;
  } };
  let finishVt;
  const gate = new Promise(resolve => { finishVt = resolve; });
  const overrides = {
    './_supabase': { getSupabase: () => db },
    './_http': { httpGet: async () => { if (concurrent) await gate; return { status: 200, data: { data: { attributes: { last_analysis_stats: { malicious: 12, harmless: 60 } } } } }; }, withTimeout: p => p },
    './_auth': { requireAuth: () => true },
    './_vtkeys': { getVtKeys: () => ['key'], getVtKeysForRequest: () => ['key'], hasVtDailyBudget: () => true, consumeVtDailyBudget() {}, shouldTryNextVtKey: () => false },
    './_usage': { logApiUsage: async () => {} }, './_ipscans': { logIpScan: async () => {} },
    './_scan-budget': { consumeScanBudget: () => true },
    './plugins': { getAvailablePlugins: () => [{ name: 'VirusTotal', check: async () => ({ source: 'VirusTotal', verdict: 'malicious', score: 80, weight: 0.3 }) }], getPluginTimeout: () => 1000, PLUGINS: [] },
    './vt': null, './correlate': null,
  };
  const saved = new Map();
  try {
    for (const [name, exports] of Object.entries(overrides)) {
      const id = require.resolve(name);
      saved.set(id, require.cache[id]);
      if (exports === null) delete require.cache[id];
      else require.cache[id] = { id, filename: id, loaded: true, exports };
    }
    const request = { method: 'GET', query: { ioc }, auth: {} };
    const res = fakeRes();
    const vt = require('./vt')(request, res);
    if (concurrent) {
      if (!correlateFirst) { finishVt(); await vt; }
      const corr = fakeRes();
      await require('./correlate')(request, corr);
      assert.equal(corr.statusCode, 200);
      assert.equal(typeof row.corr_payload.confidence, 'number');
      finishVt();
    }
    await vt;
    assert.equal(res.statusCode, 200);
    assert.equal(row.vt_verdict, 'malicious');
    assert.equal(row.scan_count, existing ? 4 : 1);
    return row;
  } finally {
    for (const [id, original] of saved) {
      if (original) require.cache[id] = original;
      else delete require.cache[id];
    }
  }
}

test('VT refresh replaces stale evidence and invalidates an older correlation', async () => {
  const row = await scenario({});
  assert.deepEqual(row.corr_payload, {});
  assert.equal(row.corr_confidence, null);
});

test('a fresh correlation-only row does not masquerade as a VT cache hit', async () => {
  const row = await scenario({ correlationOnly: true });
  assert.equal(row.vt_payload.last_analysis_stats.malicious, 12);
});

for (const ioc of ['8.8.8.8', 'example.com']) {
  for (const existing of [true, false]) {
    for (const correlateFirst of [true, false]) {
      test(`${ioc}: ${existing ? 'existing' : 'new'} cache retains correlation when ${correlateFirst ? 'correlation' : 'VT'} finishes first`, async () => {
        const row = await scenario({ ioc, existing, concurrent: true, correlateFirst });
        assert.equal(typeof row.corr_payload.confidence, 'number');
        assert.equal(row.corr_confidence, row.corr_payload.confidence);
      });
    }
  }
}
