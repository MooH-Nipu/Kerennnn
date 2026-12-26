'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const auth = require('./_auth');
const client = require('./_supabase');
const { fakeRes } = require('./_testkit');

test('prod case list, detail, edit and delete scope access by user ID; creation ignores supplied owner', async () => {
  const savedAuth = auth.requireCurrentRole;
  const savedDb = client.getSupabase;
  const env = process.env.KERENNNN_DEPLOY_ENV;
  const files = ['./ir-cases', './ir-cases/detail'].map(require.resolve);
  const originals = files.map(file => require.cache[file]);
  const id = '00000000-0000-4000-8000-000000000001';
  const filters = [];
  const inserted = [];
  auth.requireCurrentRole = async req => { req.auth = { userId: 'stable-owner', username: 'renamed', role: 'l2' }; return true; };
  client.getSupabase = () => ({ from(table) {
    const q = {
      select() { return q; }, order() { return q; }, range() { return q; }, is() { return q; },
      eq(field, value) { filters.push([table, field, value]); return q; },
      insert(value) { inserted.push(...value); return q; }, update() { return q; }, delete() { return q; },
      maybeSingle: async () => ({ data: table === 'ir_case_dev_scope' ? null : { id }, error: null }),
      then: (resolve, reject) => Promise.resolve({ data: [], count: 0, error: null }).then(resolve, reject),
    };
    return q;
  } });
  process.env.KERENNNN_DEPLOY_ENV = 'prod';
  try {
    files.forEach(file => delete require.cache[file]);
    const list = require('./ir-cases');
    const detail = require('./ir-cases/detail');
    for (const [handler, method] of [[list, 'GET'], [detail, 'GET'], [list, 'PATCH'], [list, 'DELETE']]) {
      filters.length = 0;
      const res = fakeRes();
      await handler({ method, query: { id }, body: { id, title: 'updated' } }, res);
      assert.equal(res.statusCode, 200);
      assert.ok(filters.some(([table, field, value]) => table === 'ir_cases' && field === 'created_by_id' && value === 'stable-owner'));
      assert.equal(filters.some(([, field]) => field === 'created_by'), false);
    }
    await list({ method: 'POST', body: { title: 'new', created_by_id: 'another-user' } }, fakeRes());
    assert.equal(inserted[0].created_by_id, 'stable-owner');
  } finally {
    auth.requireCurrentRole = savedAuth;
    client.getSupabase = savedDb;
    if (env === undefined) delete process.env.KERENNNN_DEPLOY_ENV;
    else process.env.KERENNNN_DEPLOY_ENV = env;
    files.forEach((file, i) => { if (originals[i]) require.cache[file] = originals[i]; else delete require.cache[file]; });
  }
});
