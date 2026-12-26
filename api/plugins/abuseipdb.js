'use strict';
const { TIPlugin } = require('./_base');
const { getTrustFactor, kp } = require('./_helpers');
const { httpGet } = require('../_http');
const { getAbuseIPDBKeys } = require('../_abuseipdbkeys');

// ── AbuseIPDB (weight 0.20, IP only) ─────────────────────────────────────

class AbuseIPDBPlugin extends TIPlugin {
  constructor() {
    super();
    this.name = 'AbuseIPDB';
    this.supportedTypes = ['ip'];
  }

  isAvailable() {
    return getAbuseIPDBKeys().length > 0;
  }

  async check(ip) {
    const keys = getAbuseIPDBKeys();
    if (!keys.length) return { source: 'AbuseIPDB', skipped: true, reason: 'No API key' };

    let lastError = null;
    let rateLimitedCount = 0;
    for (const key of keys) {
      try {
        const { status, data } = await httpGet(
          `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90&verbose`,
          { Key: key, Accept: 'application/json' }
        );
        if (status === 429) { rateLimitedCount++; continue; }
        if (status !== 200)
          return { source: 'AbuseIPDB', error: `AbuseIPDB: ${data?.errors?.[0]?.detail || `HTTP ${status}`}` };
        const d = data?.data;
        const score = d?.abuseConfidenceScore;
        if (!Number.isInteger(score) || score < 0 || score > 100)
          return { source: 'AbuseIPDB', error: 'AbuseIPDB: invalid abuseConfidenceScore payload' };
        const reports = d.totalReports || 0;
        const verdict = score >= 50 ? 'malicious' : score >= 35 ? 'suspicious' : score > 15 ? 'lowrisk' : 'clean';
        // ponytail: latest 20 comments, 2000 chars each; use provider link for full reports.
        const comments = Array.isArray(d.reports) ? d.reports.slice(0, 20).flatMap(report => {
          if (typeof report?.comment !== 'string' || !report.comment.trim()) return [];
          const comment = report.comment.trim();
          const time = typeof report.reportedAt === 'string' ? Date.parse(report.reportedAt) : NaN;
          return [{ comment: comment.slice(0, 2000), reportedAt: Number.isFinite(time) ? new Date(time).toISOString() : null,
            truncated: comment.length > 2000 }];
        }) : undefined;
        return {
          source: 'AbuseIPDB',
          verdict,
          score,
          ...(comments ? { reports: comments, reportsTruncated: d.reports.length > 20 || reports > d.reports.length } : {}),
          keyPrefix: kp(key),
          weight: 0.20 * getTrustFactor('TRUST_ABUSEIPDB'),
          meta: {
            'Abuse Score': score + '%',
            'Total Reports': reports,
            'Distinct Reporters': d.numDistinctUsers ?? '—',
            'Last Reported': d.lastReportedAt ? d.lastReportedAt.slice(0, 10) : '—',
            ISP: d.isp || '—',
            'Usage Type': d.usageType || '—',
            Country: d.countryCode || '—',
          },
          link: `https://www.abuseipdb.com/check/${ip}`,
        };
      } catch (e) {
        lastError = e;
      }
    }
    if (rateLimitedCount === keys.length)
      return { source: 'AbuseIPDB', error: 'All keys quota-exhausted (429). Try again tomorrow.' };
    return { source: 'AbuseIPDB', error: `Cannot access AbuseIPDB: ${lastError?.message || 'Unknown error'}` };
  }
}

module.exports = { AbuseIPDBPlugin };
