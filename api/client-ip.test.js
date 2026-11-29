'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { resolveTrustedClientIp } = require('./_clientip');

test('direct LAN peer cannot spoof the forward header', () => {
  assert.equal(
    resolveTrustedClientIp({ peer: '192.168.31.194', header: '203.0.113.9', fallback: '192.168.31.194' }),
    '192.168.31.194'
  );
  assert.equal(
    resolveTrustedClientIp({ peer: '10.0.0.5', header: '203.0.113.9', fallback: '10.0.0.5' }),
    '10.0.0.5'
  );
  assert.equal(
    resolveTrustedClientIp({ peer: '203.0.113.20', header: '203.0.113.9', fallback: '203.0.113.20' }),
    '203.0.113.20'
  );
});

test('loopback proxy peer is trusted', () => {
  assert.equal(
    resolveTrustedClientIp({ peer: '127.0.0.1', header: '203.0.113.9', fallback: '127.0.0.1' }),
    '203.0.113.9'
  );
  assert.equal(
    resolveTrustedClientIp({ peer: '::1', header: '203.0.113.10', fallback: '::1' }),
    '203.0.113.10'
  );
  assert.equal(
    resolveTrustedClientIp({ peer: '::ffff:127.0.0.1', header: '203.0.113.13', fallback: '::ffff:127.0.0.1' }),
    '203.0.113.13'
  );
});

test('docker bridge peer is NOT trusted by default', () => {
  // Trusting 172.16/12 silently trusted the Docker bridge: every direct client
  // NATs to the gateway there, so any of them could rotate its limiter identity.
  assert.equal(
    resolveTrustedClientIp({ peer: '172.18.0.4', header: '203.0.113.11', fallback: '172.18.0.4' }),
    '172.18.0.4'
  );
});

test('docker bridge peer is trusted only when explicitly allowlisted', () => {
  process.env.TRUSTED_PROXY_CIDRS = '172.18.0.0/16';
  try {
    assert.equal(
      resolveTrustedClientIp({ peer: '172.18.0.4', header: '203.0.113.11', fallback: '172.18.0.4' }),
      '203.0.113.11'
    );
    // Outside the configured range -> still untrusted.
    assert.equal(
      resolveTrustedClientIp({ peer: '172.19.0.4', header: '203.0.113.11', fallback: '172.19.0.4' }),
      '172.19.0.4'
    );
  } finally {
    delete process.env.TRUSTED_PROXY_CIDRS;
  }
});

test('invalid or multi-value headers fall back', () => {
  assert.equal(resolveTrustedClientIp({ peer: '127.0.0.1', header: 'not-an-ip', fallback: '127.0.0.1' }), '127.0.0.1');
  assert.equal(resolveTrustedClientIp({ peer: '127.0.0.1', header: '', fallback: '127.0.0.1' }), '127.0.0.1');
  assert.equal(
    resolveTrustedClientIp({ peer: '127.0.0.1', header: '203.0.113.12, 10.0.0.1', fallback: '127.0.0.1' }),
    '203.0.113.12'
  );
});
