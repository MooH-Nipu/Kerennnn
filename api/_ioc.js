// Shared IOC normalization — keep in sync with VirusTotal / correlate behavior.
const { isIP } = require('node:net');

function extractIOC(raw) {
  let s = String(raw ?? '').trim();

  s = s.replace(/^\[|\]$/g, '');
  s = s.replace(/^hxxps?/i, 'https');
  s = s.replace(/\[\.\]/g, '.').replace(/\(dot\)/gi, '.');

  if (/^https?:\/\//i.test(s)) {
    try {
      const u = new URL(s);
      s = u.hostname;
    } catch {
      s = s.replace(/^https?:\/\//i, '').split('/')[0];
    }
  }

  s = s.split('/')[0].split('?')[0].split('#')[0];
  // Only strip a trailing `:port` for IPv4/domain — IPv6 contains multiple colons,
  // and stripping its last hextet both corrupts valid addresses (2606:4700:4700::1111)
  // and collapses distinct IPs (a::b:1 vs a::b:2) into one cache key.
  if ((s.match(/:/g) || []).length <= 1) {
    s = s.replace(/:(\d+)$/, '');
  }
  s = s.replace(/\.$/, '');

  // Cap size: an oversized string can't be a real IOC and would fan out to
  // provider calls (quota burn). RFC 1035 caps domains at 253 octets; 2048
  // is a generous ceiling that also covers anything detectType might accept.
  if (s.length > 2048) return '';

  return s.toLowerCase();
}

const DOMAIN_MAX = 253; // RFC 1035 max domain length

function detectType(s) {
  if (isIP(s)) return 'ip';
  if (/^(?:\d+\.){3}\d+$/.test(s)) return null;
  if (/^[0-9a-f]+$/.test(s) && [32, 40, 56, 64, 96, 128].includes(s.length)) return 'hash';
  if (/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(s))
    return s.length <= DOMAIN_MAX ? 'domain' : null;
  return null;
}

/** Returns normalized IOC string or null if not an IP. */
function normalizeIpLine(raw) {
  const ioc = extractIOC(raw);
  if (detectType(ioc) !== 'ip') return null;
  return ioc;
}

module.exports = { extractIOC, detectType, normalizeIpLine };
