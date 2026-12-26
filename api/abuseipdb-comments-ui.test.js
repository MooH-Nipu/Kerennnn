'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { buildSync } = require('esbuild');
const vm = require('node:vm');
const React = require('react');
const { renderToStaticMarkup } = require('react-dom/server');

const compiled = buildSync({ entryPoints: [`${__dirname}/../src/components/vt/CorrelationPanel.tsx`],
  bundle: true, write: false, platform: 'node', format: 'cjs', external: ['react', 'react-dom'] });
const mod = { exports: {} };
vm.runInNewContext(compiled.outputFiles[0].text, { module: mod, exports: mod.exports, require });
const { CorrelationPanel } = mod.exports;
const render = source => renderToStaticMarkup(React.createElement(CorrelationPanel, { loading: false,
  data: { type: 'ip', confidence: 0, verdict: 'UNKNOWN', sources: [{ source: 'AbuseIPDB', verdict: 'unknown', score: 0, ...source }] } }));

test('AbuseIPDB comments render as escaped text in a native disclosure', () => {
  const comment = '<img src=x onerror=alert(1)>\nSSH attempts';
  const html = render({ reports: [{ comment, reportedAt: '2026-12-24T12:00:00.000Z', truncated: true }], reportsTruncated: true });
  assert.ok(html.includes('<details class="abuse-comments"><summary>AbuseIPDB comments (1)</summary>'));
  assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;\nSSH attempts'));
  assert.ok(!html.includes('<img'));
  assert.ok(html.includes('dateTime="2026-12-24T12:00:00.000Z"'));
  assert.ok(html.includes('context only, no extra score'));
  assert.ok(html.includes('Comment shortened to 2000 characters.'));
  assert.ok(html.includes('not every report'));
  assert.ok(html.includes('UNKNOWN'));
});

test('empty comments and old cached payloads have different truthful states', () => {
  assert.ok(render({ reports: [], meta: { 'Total Reports': 0 } }).includes('No reports returned by AbuseIPDB for the last 90 days.'));
  assert.ok(render({ reports: [], meta: { 'Total Reports': 1 } }).includes('No comment text returned by AbuseIPDB.'));
  assert.ok(render({}).includes('Comments unavailable in this result.'));
  assert.ok(!render({ error: 'HTTP 429' }).includes('class="abuse-comments"'));
  assert.ok(!render({ skipped: true }).includes('class="abuse-comments"'));
});
