'use strict';
// Source contract for mid-session expiry. The fetch -> reducer hop needs a real
// browser (tests/e2e/dev.spec.ts covers it), but a plain `npm test` must fail if
// the wiring is removed: without it a 401 leaves the SPA on dead tabs.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '..');
const source = file => fs.readFileSync(path.join(root, file), 'utf8');

test('apiFetch routes a 401 to the registered handler and exempts login', () => {
  const api = source('src/lib/api.ts');
  assert.match(api, /export function setUnauthorizedHandler/);
  assert.match(api, /res\.status === 401 && !path\.startsWith\('\/api\/auth\/login'\)/);
  assert.match(api, /unauthorizedHandler\?\.\(\)/);
});

test('AuthProvider converts that 401 into an expired session', () => {
  const ctx = source('src/context/AuthContext.tsx');
  assert.match(ctx, /setUnauthorizedHandler\(\(\) => dispatch\(\{ type: 'CHECK_FAIL', expired: true \}\)\)/);
  assert.match(ctx, /return \(\) => setUnauthorizedHandler\(null\)/);
  // CHECK_FAIL must clear the identity, which is what swaps the app to LoginPage.
  assert.match(ctx, /case 'CHECK_FAIL':\s*return \{ \.\.\.state, ready: true, authed: false, role: null, username: null, pending: false, sessionExpired: action\.expired === true \}/);
});

test('a cold visit with no cookie is not reported as a session expiry', () => {
  const ctx = source('src/context/AuthContext.tsx');
  const api = source('src/lib/api.ts');
  assert.match(api, /err\.reason = body\.reason;/);
  assert.match(ctx, /apiError\?\.status === 401 && typeof apiError\.reason === 'string'/);
});
