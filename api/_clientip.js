'use strict';

const net = require('net');

// Only an explicit proxy allowlist may assert a client address via CF-Connecting-IP.
// Loopback is always trusted (host-run cloudflared). Anything else must be listed in
// TRUSTED_PROXY_CIDRS: trusting all of 172.16/12 also trusted the Docker bridge, where
// every direct client NATs to the gateway and can rotate its limiter identity with one
// header. Default has no CIDRs, so a bare deployment trusts loopback only.
function ipv4ToInt(ip) {
  const parts = String(ip || '').split('.').map(Number);
  if (parts.length !== 4 || parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
}

function inCidr(ip, cidr) {
  const [range, bitsRaw] = String(cidr).split('/');
  const bits = bitsRaw === undefined ? 32 : Number(bitsRaw);
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false;
  const value = ipv4ToInt(ip);
  const base = ipv4ToInt(range);
  if (value === null || base === null) return false;
  if (bits === 0) return true;
  if (bits === 32) return value === base;
  const mask = (~((1 << (32 - bits)) - 1)) >>> 0;
  return ((value & mask) >>> 0) === ((base & mask) >>> 0);
}

function trustedCidrs() {
  return String(process.env.TRUSTED_PROXY_CIDRS || '')
    .split(',')
    .map(value => value.trim())
    .filter(Boolean);
}

function isTrustedProxyPeer(ip) {
  // Node may report IPv4 peers as ::ffff:a.b.c.d on dual-stack sockets.
  const s = String(ip || '').replace(/^::ffff:/i, '');
  if (s === '::1' || s.startsWith('127.')) return true;
  if (net.isIP(s) !== 4) return false;
  return trustedCidrs().some(cidr => inCidr(s, cidr));
}

function resolveTrustedClientIp({ peer, header, fallback }) {
  const first = String(header || '').split(',')[0].trim();
  if (isTrustedProxyPeer(peer) && net.isIP(first)) return first;
  return fallback || String(peer || '') || 'unknown';
}

module.exports = { isTrustedProxyPeer, resolveTrustedClientIp, inCidr };
