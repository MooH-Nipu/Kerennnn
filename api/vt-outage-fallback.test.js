'use strict';
/**
 * VT-outage and country-fallback contract:
 * - VT failure must not abort a scan; correlation providers still run.
 * - IP country falls back to successful Enrichment metadata when VT has none.
 * - A provider error stays visible on the card instead of rendering believable
 *   zero values.
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '..');
const source = file => fs.readFileSync(path.join(root, file), 'utf8');

test('VT failure is non-fatal and correlation still runs', () => {
  const hook = source('src/hooks/useVtScan.ts');
  // VT error is captured and rendered, not rethrown out of the scan loop.
  assert.doesNotMatch(hook, /RESOLVE_ERROR/);
  // The failed VT result keeps the provider error on the item.
  assert.match(hook, /result: \{ error: .* \} as ScanItem\['result'\]/);
  // Correlation is now a fully independent queue, so a VT failure cannot gate it
  // at all — stronger than the old "skip the cached correlation on VT failure"
  // rule, which existed only because VT and correlate shared one worker loop.
  assert.match(hook, /async function corrWorker\(\)/);
  assert.doesNotMatch(hook, /if \(!vtFailed\)/);
  assert.doesNotMatch(hook, /let vtFailed/);
});

test('IP country falls back to Enrichment then AbuseIPDB metadata when VT has none', () => {
  const ioc = source('src/lib/ioc.ts');
  const hook = source('src/hooks/useVtScan.ts');
  const card = source('src/components/vt/VtCard.tsx');
  const detail = source('src/pages/ResultPage.tsx');

  // One shared resolver owns the precedence; the three screens just call it.
  assert.match(ioc, /const COUNTRY_FALLBACK_SOURCES = \['Enrichment', 'AbuseIPDB'\]/);
  assert.match(ioc, /export function resolveCountry\(vtCountry: unknown, sources: CountrySource\[\] = \[\]\): string/);
  assert.match(hook, /return resolveCountry\(attrs\?\.country, item\.correlation\?\.sources\)/);
  assert.match(card, /const country = resolveCountry\(a\.country, item\.correlation\?\.sources\)/);
  assert.match(detail, /resolveCountry\(vtAttrs\.country, corr\?\.sources\)/);
  // No screen-local copies of the fallback chain left behind.
  assert.doesNotMatch(hook, /enrichmentCountry/);
  assert.doesNotMatch(card, /enrichmentCountry/);
});

test('resolveCountry prefers VT, then Enrichment, then AbuseIPDB and skips failed sources', () => {
  const ioc = source('src/lib/ioc.ts');
  const match = ioc.match(/export interface CountrySource[\s\S]*?\nexport function resolveCountry[\s\S]*?\n}/);
  assert.ok(match, 'resolveCountry block missing');
  const js = require('typescript').transpileModule(match[0], {
    compilerOptions: { module: require('typescript').ModuleKind.CommonJS, target: require('typescript').ScriptTarget.ES2020 },
  }).outputText;
  const module = { exports: {} };
  require('node:vm').runInNewContext(js, { module, exports: module.exports });
  const { resolveCountry } = module.exports;

  const abuse = { source: 'AbuseIPDB', meta: { Country: 'ID' } };
  const enrich = { source: 'Enrichment', meta: { Country: 'nl' } };

  assert.equal(resolveCountry('US', [enrich, abuse]), 'US');          // VT wins
  assert.equal(resolveCountry(undefined, [enrich, abuse]), 'NL');    // then Enrichment
  assert.equal(resolveCountry('', [abuse]), 'ID');                   // AbuseIPDB when VT is exhausted
  assert.equal(resolveCountry(null, [{ ...abuse, error: '429' }]), ''); // error rows ignored
  assert.equal(resolveCountry(null, [{ source: 'AbuseIPDB', meta: { Country: '—' } }]), '');
  assert.equal(resolveCountry(null, []), '');
});

test('VtCard surfaces a provider error instead of believable zero values', () => {
  const card = source('src/components/vt/VtCard.tsx');
  // result.error from a failed VT call becomes the card error.
  assert.match(card, /const providerError = item\.error \|\| String\(\(item\.result as Record<string, unknown> \| null\)\?\.error \|\| ''\)/);
  assert.match(card, /function ProviderErrorNotice/);
  // Detection bar and VT verdict must not render as if VT answered.
  assert.match(card, /\{!providerError && <DetectionBar/);
  // The verdict cell lives in the shared StatsGrid now, so assert the guard
  // itself rather than three copies of the same JSX.
  assert.match(card, /value: providerError \? 'UNAVAILABLE' : meta\.label/);
  assert.match(card, /const meta = verdictMeta\(item, v\);/);
  // Detection counters must read '—' on error, never a believable zero.
  assert.match(card, /\{ label: 'Malicious',\s+value: providerError \? '—' : mal,/);
  assert.match(card, /\{ label: 'Suspicious', value: providerError \? '—' : sus,/);
  assert.match(card, /\{ label: 'Undetected', value: providerError \? '—' : \(s\.undetected \?\? 0\) \}/);
  // Errored items still render an IP/hash/domain card (with the notice) rather
  // than falling through to the generic error card.
  assert.match(card, /const providerError = item\.error[\s\S]{0,200}if \(item\.type === 'ip'\)/);
});
