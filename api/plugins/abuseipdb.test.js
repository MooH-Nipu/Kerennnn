'use strict';
const { test, after } = require('node:test');
const assert = require('node:assert/strict');

const httpPath = require.resolve('../_http');
const keysPath = require.resolve('../_abuseipdbkeys');
const saved = [require.cache[httpPath], require.cache[keysPath]];
let response;
let requestedUrl;
require.cache[httpPath] = { id: httpPath, filename: httpPath, loaded: true, exports: {
  httpGet: async url => { requestedUrl = url; return { status: 200, data: response }; },
} };
require.cache[keysPath] = { id: keysPath, filename: keysPath, loaded: true, exports: {
  getAbuseIPDBKeys: () => ['offline-test-key'],
} };
const { AbuseIPDBPlugin } = require('./abuseipdb');
after(() => {
  for (const [index, key] of [httpPath, keysPath].entries()) {
    if (saved[index]) require.cache[key] = saved[index];
    else delete require.cache[key];
  }
});

for (const [score, verdict] of [[0, 'clean'], [1, 'clean'], [14, 'clean'], [15, 'clean'], [16, 'lowrisk'], [34, 'lowrisk'], [35, 'suspicious'], [49, 'suspicious'], [50, 'malicious'], [51, 'malicious'], [100, 'malicious']]) {
  test(`raw AbuseIPDB ${score} stays ${verdict} regardless of report count`, async () => {
    for (const reports of [0, 3, 10, 25, 5000]) {
      response = { data: { abuseConfidenceScore: score, totalReports: reports, numDistinctUsers: 12, lastReportedAt: '2026-12-24T12:00:00Z', countryCode: 'NL' } };
      const result = await new AbuseIPDBPlugin().check('203.0.113.7');
      assert.equal(result.verdict, verdict);
      assert.equal(result.score, score);
      assert.equal(result.meta['Total Reports'], reports);
      assert.equal(result.meta['Distinct Reporters'], 12);
      assert.equal(result.meta['Last Reported'], '2026-12-24');
      assert.equal(result.meta.Country, 'NL');
    }
  });
}

test('verbose reports expose bounded plain-text comments without changing the verdict', async () => {
  const comment = '<img src=x onerror=alert(1)> SSH attempts\nsecond line';
  response = { data: { abuseConfidenceScore: 0, totalReports: 1, reports: [
    { reportedAt: '2026-12-24T12:00:00Z', comment, reporterId: 123 },
  ] } };
  const result = await new AbuseIPDBPlugin().check('182.3.7.23');
  assert.equal(new URL(requestedUrl).searchParams.has('verbose'), true);
  assert.equal(result.verdict, 'clean');
  assert.equal(result.score, 0);
  assert.deepEqual(result.reports, [{ reportedAt: '2026-12-24T12:00:00.000Z', comment, truncated: false }]);
  assert.equal(result.reportsTruncated, false);
});

test('comments distinguish an empty response from unavailable or invalid reports', async () => {
  for (const [reports, expected] of [[[], []], [undefined, undefined], [null, undefined], [{}, undefined]]) {
    response = { data: { abuseConfidenceScore: 0, reports } };
    assert.deepEqual((await new AbuseIPDBPlugin().check('182.3.7.23')).reports, expected);
  }
  response = { data: { abuseConfidenceScore: 50, reports: [null, {}, { comment: 123 }, { comment: '  ' },
    { comment: 'SSH attempts', reportedAt: 'invalid', reporterId: 123 },
  ] } };
  const result = await new AbuseIPDBPlugin().check('182.3.7.23');
  assert.deepEqual(result.reports, [{ comment: 'SSH attempts', reportedAt: null, truncated: false }]);
  assert.equal(result.verdict, 'malicious');
});

test('report count and comment length are capped with visible truncation metadata', async () => {
  response = { data: { abuseConfidenceScore: 90, totalReports: 100, reports: Array.from({ length: 100 }, () => ({
    reportedAt: '2026-12-24T12:00:00Z', comment: 'x'.repeat(3000),
  })) } };
  const result = await new AbuseIPDBPlugin().check('182.3.7.23');
  assert.equal(result.reports.length, 20);
  assert.ok(result.reports.every(report => report.comment.length === 2000 && report.truncated));
  assert.equal(result.reportsTruncated, true);
  assert.equal(result.verdict, 'malicious');
});

test('malformed or invalid raw scores are errors, never fabricated clean zero', async () => {
  for (const data of [null, {}, [], { data: null }, { data: {} }, ...[-1, 101, 1.5, '90', null, false, NaN, Infinity].map(abuseConfidenceScore => ({ data: { abuseConfidenceScore } }))]) {
    response = data;
    const result = await new AbuseIPDBPlugin().check('203.0.113.7');
    assert.equal(typeof result.error, 'string');
    assert.equal(result.verdict, undefined);
    assert.equal(result.score, undefined);
  }
});
