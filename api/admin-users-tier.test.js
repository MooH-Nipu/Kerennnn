'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { canAssignRole, canManageTarget } = require('./admin/users');

// These assertions encode the fixed policy: a role may only act on accounts
// strictly below its own tier. The previous version asserted that l2 could
// promote to soc_lead and could manage a peer l2, which was the vulnerability.

test('l2 cannot mint or promote to admin or soc_lead', () => {
  assert.equal(canAssignRole('l2', 'admin'), false);
  assert.equal(canAssignRole('l2', 'soc_lead'), false);
  assert.equal(canAssignRole('l2', 'l2'), false);
  assert.equal(canAssignRole('l2', 'l1'), true);
  assert.equal(canAssignRole('admin', 'admin'), true);
  assert.equal(canAssignRole('admin', 'soc_lead'), true);
});

test('l2 cannot modify, rename, re-password or delete an admin or soc_lead', () => {
  assert.equal(canManageTarget('l2', 'admin'), false);
  assert.equal(canManageTarget('l2', 'soc_lead'), false);
  assert.equal(canManageTarget('l2', 'l2'), false);
  assert.equal(canManageTarget('l2', 'l1'), true);
  assert.equal(canManageTarget('admin', 'admin'), true);
  assert.equal(canManageTarget('soc_lead', 'l2'), true);
  assert.equal(canManageTarget('soc_lead', 'soc_lead'), false);
});
