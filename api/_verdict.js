'use strict';

/**
 * Confidence → operational label. Thresholds mirror confLabel() in
 * src/lib/ioc.ts; duplicated on purpose (server is CommonJS, UI is TS).
 */
function labelFromConfidence(score) {
  if (score === null || score === undefined || score === '') return 'UNKNOWN';
  const n = Number(score);
  if (!Number.isFinite(n)) return 'UNKNOWN';
  if (n >= 70) return 'HIGH RISK';
  if (n >= 40) return 'MEDIUM RISK';
  if (n >= 15) return 'LOW RISK';
  return 'LIKELY CLEAN';
}

/** VirusTotal engine counts → verdict. Mirrors calcVerdict() in src/lib/ioc.ts. */
function calcVtVerdict(malicious, suspicious, total) {
  const mal = Number(malicious) || 0;
  const sus = Number(suspicious) || 0;
  const sum = Number(total) || 0;
  if (!sum) return 'UNKNOWN';
  if (mal > 3) return 'MALICIOUS';
  if (mal > 0 || sus > 3) return 'SUSPICIOUS';
  return 'CLEAN';
}

/** Pulls the VT engine block out of the /api/vt response body. */
function vtStats(vtBody) {
  const attrs = (vtBody && vtBody.data && vtBody.data.attributes) || {};
  const stats = attrs.last_analysis_stats || {};
  const malicious = Number(stats.malicious) || 0;
  const suspicious = Number(stats.suspicious) || 0;
  const undetected = Number(stats.undetected) || 0;
  const harmless = Number(stats.harmless) || 0;
  const total = Object.values(stats).reduce((sum, value) => sum + (Number(value) || 0), 0);
  return {
    malicious, suspicious, undetected, harmless, total,
    reputation: typeof attrs.reputation === 'number' ? attrs.reputation : null,
    country: typeof attrs.country === 'string' ? attrs.country : null,
    asn: typeof attrs.asn === 'number' ? attrs.asn : null,
    asOwner: typeof attrs.as_owner === 'string' ? attrs.as_owner : null,
    verdict: calcVtVerdict(malicious, suspicious, total),
  };
}

// IP feed misses are absence of evidence, not independent clean votes.
function evidenceSources(sources, iocType) {
  const valid = (Array.isArray(sources) ? sources : []).filter(s => s && !s.error && !s.skipped && s.verdict);
  if (iocType !== 'ip') return valid;
  return valid.filter(s => {
    if (s.source === 'AbuseIPDB') return Number.isInteger(s.score) && s.score >= 0 && s.score <= 100;
    if (s.source === 'Enrichment' || s.verdict === 'unknown') return false;
    if (s.source === 'AlienVault OTX' || s.source === 'Abuse.ch') return s.verdict !== 'clean';
    if (s.source === 'VirusTotal' && s.verdict === 'clean') return Number(s.meta?.Harmless) > 0;
    return ['malicious', 'suspicious', 'lowrisk', 'clean'].includes(s.verdict);
  });
}

// Kept in parity with src/lib/ioc.ts by ip-evidence.test.js (CJS server / TS UI).
function operationalVerdict(vtVerdict, confidence, sources, iocType, serverVerdict) {
  if (['MALICIOUS', 'SUSPICIOUS', 'LOW RISK', 'CLEAN', 'UNKNOWN'].includes(serverVerdict)) {
    if (vtVerdict === 'MALICIOUS') return 'MALICIOUS';
    if (vtVerdict === 'SUSPICIOUS' && !['MALICIOUS', 'SUSPICIOUS'].includes(serverVerdict)) return 'SUSPICIOUS';
    return serverVerdict;
  }
  const valid = evidenceSources(sources, iocType);
  const malicious = valid.filter(s => s.verdict === 'malicious');
  const independent = new Set(malicious.map((s, i) => s.source || i)).size;
  const abuse = iocType === 'ip' ? valid.find(s => s.source === 'AbuseIPDB')?.score ?? -1 : -1;
  if (vtVerdict === 'MALICIOUS' || confidence >= 70 || abuse >= 50 || independent >= 2) return 'MALICIOUS';
  if (vtVerdict === 'SUSPICIOUS' || confidence >= 40 || abuse >= 35 || malicious.length || valid.some(s => s.verdict === 'suspicious')) return 'SUSPICIOUS';
  if (confidence >= 15 || abuse >= 0 || valid.some(s => s.verdict === 'lowrisk')) return 'LOW RISK';
  if ((vtVerdict === 'CLEAN' && iocType !== 'ip') || valid.some(s => s.verdict === 'clean')) return 'CLEAN';
  return 'UNKNOWN';
}

async function privateVerdict(ioc, type, verdict) {
  if (type !== 'ip' || verdict === 'MALICIOUS' || verdict === 'SUSPICIOUS') return verdict;
  const { isPrivateIp } = await import('../src/lib/ipscope.mjs');
  return isPrivateIp(ioc) ? 'PRIVATE' : verdict;
}

module.exports = { labelFromConfidence, calcVtVerdict, vtStats, evidenceSources, operationalVerdict, privateVerdict };
