'use strict';
const { before, after, test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { PGlite } = require('@electric-sql/pglite');
const { canAccess } = require('./ir-cases/workspace');
const { makeSessionToken, revalidateRequestIdentity } = require('./_auth');
const { fakeRes } = require('./_testkit');

const db = new PGlite();
const ADMIN = '00000000-0000-4000-8000-000000000001';
const OWNER = '00000000-0000-4000-8000-000000000002';
const OTHER = '00000000-0000-4000-8000-000000000003';
const migration = fs.readFileSync(path.join(__dirname, '../supabase/bugfix_integrity.sql'), 'utf8');
const originalSecret = process.env.APP_AUTH_SECRET;

before(async () => {
  await db.exec('create role anon; create role authenticated; create role service_role;');
  for (const file of ['app_users.sql', 'audit_log.sql', 'multi_team_access.sql', 'ir_case_workspace.sql']) {
    await db.exec(fs.readFileSync(path.join(__dirname, '../supabase', file), 'utf8'));
  }
  await db.query("insert into app_users(id,username,password_hash,role) values ($1,'admin','hash-a','admin'),($2,'alice','hash-b','l1'),($3,'other','hash-c','l1')", [ADMIN, OWNER, OTHER]);
  // Exercise upgrade of existing production and dev rows, including a renamed dev owner.
  await db.query("insert into ir_cases(title,created_by) values ('legacy-prod','alice')");
  await db.query("select ir_create_dev_cases($1::jsonb,$2::uuid)", [JSON.stringify([{ title: 'legacy-dev', created_by: 'alice' }]), OWNER]);
  await db.query("update ir_cases set created_by = 'outdated-name' where title = 'legacy-dev'");
  await db.exec(migration);
});

after(async () => {
  await db.close();
  if (originalSecret === undefined) delete process.env.APP_AUTH_SECRET;
  else process.env.APP_AUTH_SECRET = originalSecret;
});

test('migration backfills stable prod and dev ownership and survives username reuse', async () => {
  const { rows } = await db.query('select * from ir_cases order by title');
  assert.equal(rows.length, 2);
  assert.ok(rows.every(row => row.created_by_id === OWNER));
  await db.query("update app_users set username = 'alice-renamed' where id = $1", [OWNER]);
  await db.query("update app_users set username = 'alice' where id = $1", [OTHER]);
  for (const row of rows) {
    assert.equal(canAccess({ role: 'l1', userId: OWNER, username: 'alice-renamed' }, row), true);
    assert.equal(canAccess({ role: 'l1', userId: OTHER, username: 'alice' }, row), false);
  }
  await db.exec(migration);
  const afterRerun = await db.query('select created_by_id from ir_cases');
  assert.ok(afterRerun.rows.every(row => row.created_by_id === OWNER));
});

test('existing dev creation RPC assigns stable ownership to newly created cases', async () => {
  await db.query('select ir_create_dev_cases($1::jsonb,$2::uuid)', [JSON.stringify([{ title: 'new-dev', created_by: 'alice-renamed' }]), OWNER]);
  const { rows: [row] } = await db.query("select * from ir_cases where title = 'new-dev'");
  assert.equal(row.created_by_id, OWNER);
});

test('password reset through the actual user RPC revokes a previously valid session', async () => {
  process.env.APP_AUTH_SECRET = 'regression-test-secret';
  const token = makeSessionToken({ userId: OWNER, username: 'alice-renamed', role: 'l1', ver: 0 }, process.env.APP_AUTH_SECRET);
  const client = { from: () => ({ select() { return this; }, eq() { return this; }, async maybeSingle() { const { rows } = await db.query('select * from app_users where id = $1', [OWNER]); return { data: rows[0], error: null }; } }) };
  const request = () => ({ path: '/api/auth/me', headers: { cookie: `soc_session=${token}` } });
  assert.equal(await revalidateRequestIdentity(request(), fakeRes(), client), true);
  await db.query("select mutate_app_user_v2(p_actor_id => $1, p_operation => 'update', p_target_id => $2, p_password_hash => 'replacement-hash')", [ADMIN, OWNER]);
  const res = fakeRes();
  assert.equal(await revalidateRequestIdentity(request(), res, client), false);
  assert.equal(res.statusCode, 401);
  assert.equal(res.body.reason, 'revoked');
  await db.query("update app_users set username = 'alice-renamed', password_hash = 'replacement-hash' where id = $1", [OWNER]);
  const { rows: [user] } = await db.query('select session_version from app_users where id = $1', [OWNER]);
  assert.equal(user.session_version, 1, 'unchanged passwords must not revoke sessions again');
});

test('rerunning ownership backfill never claims an orphan case by a reused name', async () => {
  await db.query("insert into ir_cases(title,created_by,created_by_id) values ('orphan','alice',$1)", [OTHER]);
  await db.query('delete from app_users where id = $1', [OTHER]);
  await db.query("insert into app_users(username,password_hash,role) values ('alice','hash-d','l1')");
  await db.exec(migration);
  const { rows: [row] } = await db.query("select * from ir_cases where title = 'orphan'");
  assert.equal(row.created_by_id, null);
  assert.equal(canAccess({ role: 'l1', username: 'alice', userId: 'replacement-account' }, row), false);
});
