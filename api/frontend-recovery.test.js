'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const ts = require('typescript');

function load(file, imports, globals = {}) {
  const module = { exports: {} };
  const source = fs.readFileSync(path.join(__dirname, '..', file), 'utf8');
  const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText;
  vm.runInNewContext(js, { module, exports: module.exports, require: name => {
    assert.ok(name in imports, `unexpected import ${name}`);
    return imports[name];
  }, setTimeout, ...globals });
  return module.exports;
}

test('failed and partial history imports retain pending rows and retry without duplicate writes', async () => {
  const rows = ['newest', 'oldest'].map(id => ({ id, input: id, count: 0, items: [] }));
  const storage = new Map([['socToolboxScanHistory', JSON.stringify(rows)]]);
  const writes = [];
  let fail = true;
  const hook = load('src/hooks/useScanHistory.ts', {
    react: {}, '../context/AuthContext': {},
    '../lib/api': { api: { history: { add: async input => { if (input === 'newest' && fail) throw new Error('offline'); writes.push(input); } } } },
  }, { localStorage: { getItem: key => storage.get(key) ?? null, setItem: (key, value) => storage.set(key, value), removeItem: key => storage.delete(key) } });
  await Promise.all([hook.importLocalHistory(), hook.importLocalHistory()]);
  assert.deepEqual(writes, ['oldest']);
  assert.deepEqual(JSON.parse(storage.get('socToolboxScanHistory')).map(row => row.id), ['newest']);
  assert.equal(storage.has('socToolboxScanHistoryImported'), false);
  fail = false;
  await hook.importLocalHistory();
  assert.deepEqual(writes, ['oldest', 'newest']);
  assert.equal(storage.has('socToolboxScanHistory'), false);
  assert.equal(storage.get('socToolboxScanHistoryImported'), '1');
});

test('rescanning an IOC revalidates VT with the server while correlation remains independent', async () => {
  let vtCalls = 0;
  let corrCalls = 0;
  let finishVt;
  let waitForVt = true;
  const gate = new Promise(resolve => { finishVt = resolve; });
  const hook = load('src/hooks/useVtScan.ts', {
    react: { useReducer: (_, initial) => [initial, () => {}], useRef: current => ({ current }), useCallback: fn => fn },
    '../lib/ioc': { parseIocList: ioc => [{ ioc, type: 'ip' }] },
    '../lib/ipscope.mjs': {},
    '../lib/api': { api: { scan: {
      vt: async () => { vtCalls++; if (waitForVt) await gate; return { data: { attributes: {} } }; },
      correlate: async () => { corrCalls++; return { sources: [] }; },
    } } },
  }, { fetch: async () => ({ json: async () => ({ availableKeys: 1 }) }) }).useVtScan();
  const scan = hook.runScan('8.8.8.8');
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(corrCalls, 1, 'correlation must not wait for VT');
  finishVt();
  await scan;
  waitForVt = false;
  await hook.runScan('8.8.8.8');
  assert.equal(vtCalls, 2);
  assert.equal(corrCalls, 2);
});
