'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const ts = require('typescript');
const { calculateOptimizedConfidence, collectRiskFactors, buildVtResult } = require('./correlate');
const { operationalVerdict: serverVerdict } = require('./_verdict');
const { scanBatch } = require('./_v1-scan-core');

const moduleStub = { exports: {} };
vm.runInNewContext(ts.transpileModule(fs.readFileSync(`${__dirname}/../src/lib/ioc.ts`, 'utf8'), {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 },
}).outputText, { module: moduleStub, exports: moduleStub.exports, URL });
const ui = moduleStub.exports;
const abuse = score => ({ source: 'AbuseIPDB', score, weight: 0.2,
  verdict: score >= 50 ? 'malicious' : score >= 35 ? 'suspicious' : score > 15 ? 'lowrisk' : 'clean',
  meta: { 'Total Reports': 5000, ISP: 'DigitalOcean', 'Usage Type': 'Hosting' } });
const noHits = [
  { source: 'AlienVault OTX', verdict: 'clean', score: 0, meta: { 'Pulse Count': 0 } },
  { source: 'Abuse.ch', verdict: 'clean', score: 0, meta: { 'URL Count': 0 } },
  { source: 'Enrichment', meta: { Org: 'DigitalOcean', 'Age (days)': 2 } },
];
const healthy = buildVtResult({ malicious: 0, suspicious: 0, harmless: 40, undetected: 30 }, '203.0.113.7', 'ip');
const modes = [
  ['429', { source: 'VirusTotal', error: 'HTTP 429' }, 'UNKNOWN'],
  ['timeout', { source: 'VirusTotal', error: 'timed out' }, 'UNKNOWN'],
  ['no key', { source: 'VirusTotal', skipped: true }, 'UNKNOWN'],
  ['healthy', healthy, 'CLEAN'],
];
const scoreRows = rows => calculateOptimizedConfidence(rows, collectRiskFactors(rows), {
  iocType: 'ip', enrichmentMeta: noHits[2].meta, scanCount: 1000, hoursSinceLastSeen: 0,
});

for (const [mode, vt, vtLabel] of modes) {
  for (const [raw, expected, min, max] of [[0, 'CLEAN', 0, 14], [1, 'CLEAN', 0, 14], [14, 'CLEAN', 0, 14], [15, 'CLEAN', 0, 14], [16, 'LOW RISK', 15, 39], [34, 'LOW RISK', 15, 39], [35, 'SUSPICIOUS', 40, 69], [49, 'SUSPICIOUS', 40, 69], [50, 'MALICIOUS', 70, 100], [51, 'MALICIOUS', 70, 100], [100, 'MALICIOUS', 70, 100]]) {
    test(`VT ${mode} + all remaining TI + raw ${raw} => ${expected}`, async () => {
      const rows = [vt, abuse(raw), ...noHits];
      const result = scoreRows(rows);
      assert.equal(result.verdict, expected);
      assert.ok(result.confidence >= min && result.confidence <= max, `${result.confidence} outside ${min}..${max}`);
      assert.equal(result.coverage.vt, mode === 'healthy' ? 'available' : 'unavailable');
      assert.equal(result.coverage.singleSource, mode !== 'healthy');
      if (raw >= 50) assert.ok(result.coverage.warnings.some(w => /single.source|conflict/i.test(w)));
      assert.equal(serverVerdict(vtLabel, result.confidence, rows, 'ip'), expected);
      assert.equal(ui.operationalVerdict({ label: vtLabel, cls: '' }, result.confidence, rows, result.verdict, 'ip').label, expected);
      const out = await scanBatch({ rawIocs: ['203.0.113.7'], allowedTypes: ['ip'], auth: { userId: 'fixture' }, vtHandler: 'vt', correlateHandler: 'corr',
        invoke: async handler => handler === 'vt'
          ? mode === 'healthy' ? { status: 200, body: { data: { attributes: { last_analysis_stats: { harmless: 40, undetected: 30 } } } } }
            : { status: 503, body: { error: vt.error || 'No API key' } }
          : { status: 200, body: { ...result, scoring: { version: 7, coverage: result.coverage }, sources: rows } },
      });
      assert.equal(out.results[0].verdict, expected);
      assert.equal(out.results[0].confidence, result.confidence);
      assert.deepEqual(out.results[0].scoring.coverage, result.coverage);
    });
  }
}

test('fresh positive VT and corroborated feeds raise low AbuseIPDB tiers', () => {
  const strongVt = buildVtResult({ malicious: 4, harmless: 60, undetected: 20 }, '203.0.113.7', 'ip');
  assert.equal(scoreRows([strongVt, abuse(1), ...noHits]).verdict, 'MALICIOUS');
  const feeds = [
    { source: 'Abuse.ch', verdict: 'malicious', score: 80, meta: { 'Online URLs': 1 } },
    { source: 'AlienVault OTX', verdict: 'malicious', score: 90, meta: { 'Pulse Count': 8 } },
  ];
  for (const feed of feeds) assert.equal(scoreRows([modes[0][1], abuse(0), feed]).verdict, 'SUSPICIOUS');
  assert.equal(scoreRows([healthy, abuse(1), ...feeds]).verdict, 'MALICIOUS');
});

test('no-hit/context/errors never manufacture clean or elevated risk', () => {
  for (const rows of [noHits, modes.slice(0, 3).map(x => x[1]), [{ source: 'VirusTotal', error: 'timeout', verdict: 'malicious' }, ...noHits]]) {
    const result = scoreRows(rows);
    assert.equal(result.verdict, 'UNKNOWN');
    assert.equal(result.confidence, 0);
    assert.equal(result.activeSourceCount, 0);
    assert.equal(ui.operationalVerdict({ label: 'UNKNOWN', cls: '' }, 0, rows, undefined, 'ip').label, 'UNKNOWN');
  }
  const undetectedOnly = buildVtResult({ undetected: 70 }, '203.0.113.7', 'ip');
  assert.equal(scoreRows([undetectedOnly, ...noHits]).verdict, 'UNKNOWN');
  assert.equal(scoreRows([healthy, ...noHits]).verdict, 'CLEAN');
});

test('missing, invalid or failed AbuseIPDB data never becomes zero-score CLEAN', () => {
  const invalid = [undefined, null, '', '0', -1, 101, 0.5, false, NaN, Infinity];
  const rows = invalid.map(score => ({ ...abuse(0), score }));
  rows.push({ ...abuse(0), error: 'HTTP 429' }, { ...abuse(0), skipped: true });
  for (const row of rows) {
    assert.equal(scoreRows([row]).verdict, 'UNKNOWN');
    assert.equal(serverVerdict('UNKNOWN', 0, [row], 'ip'), 'UNKNOWN');
    assert.equal(ui.operationalVerdict({ label: 'UNKNOWN', cls: '' }, 0, [row], undefined, 'ip').label, 'UNKNOWN');
  }
});

test('report count remains explanation, not another risk bonus', () => {
  assert.equal(collectRiskFactors([abuse(49)]).find(f => f.type === 'many_reports').bonus, 0);
});

test('public API and UI preserve private override without hiding detections', async () => {
  const { privateVerdict } = require('./_verdict');
  for (const ioc of ['10.1.2.3', '127.0.0.1', '192.168.1.1', 'fc00::1', '::ffff:10.1.1.1']) {
    for (const verdict of ['CLEAN', 'UNKNOWN', 'LOW RISK', 'MALICIOUS', 'SUSPICIOUS']) {
      assert.equal(await privateVerdict(ioc, 'ip', verdict), ui.privateVerdict(true, { label: verdict, cls: '' }).label);
    }
  }
  assert.equal(await privateVerdict('203.0.113.7', 'ip', 'CLEAN'), 'CLEAN');
});

test('late positive VT cannot be hidden by a weaker correlation verdict', () => {
  for (const label of ['MALICIOUS', 'SUSPICIOUS']) {
    assert.equal(serverVerdict(label, 0, [], 'ip', 'CLEAN'), label);
    assert.equal(ui.operationalVerdict({ label, cls: '' }, 0, [], 'CLEAN', 'ip').label, label);
  }
});

test('server and client fallback agree without a new aggregate verdict', () => {
  for (const [mode, vt, label] of modes) {
    for (const raw of [0, 1, 14, 15, 16, 34, 35, 49, 50, 51, 100]) {
      const rows = [vt, abuse(raw), ...noHits];
      assert.equal(ui.operationalVerdict({ label, cls: '' }, 0, rows, undefined, 'ip').label, serverVerdict(label, 0, rows, 'ip'), `${mode}/${raw}`);
    }
  }
});
