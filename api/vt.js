const { extractIOC, detectType } = require('./_ioc');
const { isCompleteCorrelationPayload } = require('./_correlation-cache');
const { cacheTtlHours, isFreshCacheRow } = require('./_vt-cache-policy');
const { getSupabase } = require('./_supabase');
const { getVtKeys, getVtKeysForRequest, getVtAvailableKeyCount, getNextVtQuotaResetAt, getNextVtCooldownAt, markVtKeyRateLimited, markVtKeyQuotaExceeded, shouldTryNextVtKey, isVtKeyQuotaExceeded, isVtTemporaryRateLimit, isVtQuotaExceeded, isVtBadKey, hasVtDailyBudget, consumeVtDailyBudget } = require('./_vtkeys');
const { httpGet } = require('./_http');
const { requireAuth } = require('./_auth');
const { logApiUsage } = require('./_usage');
const { logIpScan } = require('./_ipscans');
const { consumeScanBudget } = require('./_scan-budget');

function dateMinusDaysIso(days) {
  const ms = Math.max(0, Number(days) || 0) * 24 * 60 * 60 * 1000;
  return new Date(Date.now() - ms).toISOString();
}

// Curated VT attribute subset persisted per IOC type for the deep-analysis page
// (vt_ioc_cache.vt_payload). Stored flat (no nesting) — ResultPage reads it directly.
function buildVtCachePayload(type, attrs) {
  const a = attrs || {};
  if (type === 'domain') {
    return {
      last_analysis_stats: a.last_analysis_stats || {},
      reputation: a.reputation,
      registrar: a.registrar,
      creation_date: a.creation_date,
      last_update_date: a.last_update_date,
      categories: a.categories,
    };
  }
  if (type === 'hash') {
    return {
      last_analysis_stats: a.last_analysis_stats || {},
      reputation: a.reputation,
      names: Array.isArray(a.names) ? a.names.slice(0, 5) : undefined,
      type_description: a.type_description,
      magic: a.magic,
      size: a.size,
      first_submission_date: a.first_submission_date,
      last_analysis_date: a.last_analysis_date,
    };
  }
  return a;
}

module.exports = async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
  if (req.method === 'OPTIONS') return res.status(200).end();

  // Auth required: this endpoint spends the server's paid VirusTotal keys.
  if (!requireAuth(req, res)) return;

  // ── Health check ──────────────────────────────
  if (req.query.health === '1') {
    // Counts only: key material/prefixes and runtime versions stay off this route.
    return res.status(200).json({
      ok: true,
      totalKeys: getVtKeys().length,
      availableKeys: getVtAvailableKeyCount(),
    });
  }

  // Key selection happens after the cache short-circuit below: a cached response
  // must not pay for key rotation, which used to stat the state file per request.

  // ── Validation ────────────────────────────────
  if (getVtKeys().length === 0) {
    const configuredKeys = getVtKeys();
    const cooldownAt = getNextVtCooldownAt();
    if (configuredKeys.length && cooldownAt) {
      const retryAfter = Math.max(1, Math.ceil((cooldownAt - Date.now()) / 1000));
      res.setHeader('Retry-After', String(retryAfter));
      return res.status(429).json({
        error: {
          code: 'VT_TEMPORARY_RATE_LIMIT',
          message: 'All available VirusTotal API keys are temporarily rate-limited.',
          retryable: true,
        },
      });
    }
    const resetAt = getNextVtQuotaResetAt();
    if (configuredKeys.length && configuredKeys.every(isVtKeyQuotaExceeded)) {
      return res.status(429).json({
        error: {
          code: 'VT_QUOTA_EXHAUSTED',
          message: `All ${configuredKeys.length} VirusTotal API key(s) exhausted their quota. Automatic retry disabled.`,
          retryable: false,
          ...(resetAt ? { resetAt: new Date(resetAt).toISOString() } : {}),
        },
      });
    }
    return res.status(500).json({
      error: { message: 'No API keys configured. Set VT_API_KEY in environment variables.' },
    });
  }

  const { ioc: rawIoc } = req.query;
  if (!rawIoc) {
    return res.status(400).json({ error: { message: 'Missing ?ioc= param.' } });
  }

  // ── Clean + detect ────────────────────────────
  const ioc = extractIOC(rawIoc);
  const type = detectType(ioc);

  if (!type) {
    return res.status(400).json({
      error: {
        message: `Cannot detect IOC type for: "${ioc}". Supports IP, domain, hash (MD5/SHA-1/SHA-256/SHA-512).`,
      },
    });
  }

  // Count every user IP lookup, whether it hits the cache or VirusTotal.
  if (type === 'ip') logIpScan(req, ioc).catch(() => {});

  // For IPs: short-circuit from DB cache — skip VT API call entirely
  if (type === 'ip') {
    const supabase = getSupabase();
    if (supabase) {
      try {
        const { data: cached } = await supabase
          .from('vt_ip_cache')
          .select('id,ip,vt_payload,vt_stats,vt_verdict,scan_count,first_scanned_at,last_scanned_at,corr_payload,corr_confidence')
          .eq('ip', ioc)
          .maybeSingle();

        if (cached?.vt_payload?.last_analysis_stats && Object.keys(cached.vt_payload.last_analysis_stats).length > 0 && isFreshCacheRow(cached)) {
          return res.status(200).json({
            data: { attributes: cached.vt_payload },
            _meta: {
              type: 'ip',
              ioc,
              original: rawIoc,
              cache: {
                enabled: true,
                seenBefore: true,
                stableId: cached.id || null,
                scanCount: cached.scan_count || 0,
                lastSeen: cached.last_scanned_at,
                fromCache: true,
                corrPayload: isCompleteCorrelationPayload(cached.corr_payload) ? cached.corr_payload : null,
              },
            },
          });
        }
      } catch {
        // DB error — fall through to VT API
      }
    }
  }

  const urlMap = {
    hash: `https://www.virustotal.com/api/v3/files/${encodeURIComponent(ioc)}`,
    ip: `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(ioc)}`,
    domain: `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(ioc)}`,
  };

  const vtUrl = urlMap[type];

  // All keys unusable (cooling down or quota-exhausted) -> tell the caller before
  // spending a rate-limit attempt. Selected here so cache hits never reach it.
  const apiKeys = getVtKeysForRequest();
  if (apiKeys.length === 0) {
    const cooldownAt = getNextVtCooldownAt();
    if (cooldownAt) {
      const retryAfter = Math.max(1, Math.ceil((cooldownAt - Date.now()) / 1000));
      res.setHeader('Retry-After', String(retryAfter));
      return res.status(429).json({
        error: {
          code: 'VT_TEMPORARY_RATE_LIMIT',
          message: 'All available VirusTotal API keys are temporarily rate-limited.',
          retryable: true,
        },
      });
    }
    return res.status(429).json({
      error: {
        code: 'VT_QUOTA_EXHAUSTED',
        message: 'All VirusTotal API keys exhausted their quota. Automatic retry disabled.',
        retryable: false,
      },
    });
  }

  // ── Try each key; on quota/rate-limit or bad key, auto-switch to next for this IOC ──
  if (!consumeScanBudget(req, res, 'vt')) return;
  // Shared daily pool: without this the configured limit was display-only and the
  // paid pool could be drained to zero before anyone noticed.
  if (!hasVtDailyBudget()) {
    return res.status(429).json({
      error: {
        code: 'VT_DAILY_POOL_EXHAUSTED',
        message: 'The shared daily VirusTotal quota is exhausted. Retry after the UTC reset.',
        retryable: false,
      },
    });
  }
  let lastError = null;
  let rateLimitedCount = 0;
  let quotaExceededCount = 0;
  let badKeyCount = 0;

  for (let i = 0; i < apiKeys.length; i++) {
    if (!hasVtDailyBudget()) {
      return res.status(429).json({ error: { code: 'VT_DAILY_POOL_EXHAUSTED', message: 'The shared daily VirusTotal quota is exhausted.', retryable: false } });
    }
    const keyPrefix = apiKeys[i].slice(0, 8) + '…';
    // Every attempt is a real billed request, including the ones that fail on
    // quota/rate-limit, so count it against the shared pool before sending.
    consumeVtDailyBudget();
    const requestStartedAt = new Date().toISOString();
    try {
      const { status, data } = await httpGet(
        vtUrl,
        {
          'x-apikey': apiKeys[i],
          Accept: 'application/json',
          'User-Agent': 'Charlie-kerennnn/1.0',
        },
        { timeout: 10000 }
      );

      if (shouldTryNextVtKey(status, data)) {
        if (isVtQuotaExceeded(status, data)) {
          quotaExceededCount++;
          markVtKeyQuotaExceeded(apiKeys[i]);
        } else if (isVtTemporaryRateLimit(status, data)) {
          rateLimitedCount++;
          markVtKeyRateLimited(apiKeys[i]);
        } else if (isVtBadKey(status, data)) {
          badKeyCount++;
        }
        // Every failed attempt is a real outbound VT request: log it so the
        // dashboard pool count matches what VT actually consumed.
        const failOutcome = isVtQuotaExceeded(status, data) ? 'quota_exhausted'
          : isVtTemporaryRateLimit(status, data) ? 'rate_limited' : 'bad_key';
        logApiUsage(req, { service: 'VirusTotal', ioc_type: type, outcome: failOutcome, api_key: keyPrefix }).catch(() => {});
        continue;
      }

      // Inject meta so frontend knows cleaned IOC + type
      if (status === 200 && data.data) {
        data._meta = { type, ioc, original: rawIoc };
      }

      // Cache IP scans (Supabase) for "seen before" + recent list
      if (status === 200 && data.data && type === 'ip') {
        const supabase = getSupabase();
        if (supabase) {
          const ttlDays = 15;
          const cutoffIso = dateMinusDaysIso(ttlDays);
          try {
            // Lazy cleanup TTL
            await supabase.from('vt_ip_cache').delete().lt('first_scanned_at', cutoffIso);
          } catch {
            // ignore cleanup errors (do not block VT response)
          }

          let existing = null;
          try {
            const { data: row } = await supabase
              .from('vt_ip_cache')
              .select('id,ip,scan_count,last_scanned_at,first_scanned_at,corr_payload')
              .eq('ip', ioc)
              .maybeSingle();
            existing = row || null;
          } catch {
            existing = null;
          }

          const lastStats = data?.data?.attributes?.last_analysis_stats || {};
          const malicious = lastStats.malicious || 0;
          const suspicious = lastStats.suspicious || 0;
          const total = Object.values(lastStats).reduce((a, b) => a + b, 0);
          const vtVerdict =
            malicious > 3
              ? 'malicious'
              : malicious > 0 || suspicious > 3
                ? 'suspicious'
                : total === 0
                  ? 'unknown'
                  : 'clean';

          const cacheMeta = {
            enabled: true,
            ttlDays,
            seenBefore: !!existing,
            stableId: existing ? existing.id || null : null,
            scanCount: existing ? Number(existing.scan_count || 0) : 0,
            lastSeen: existing ? existing.last_scanned_at || null : null,
          };
          data._meta.cache = cacheMeta;

          // Refresh stale rows in place so a newer verdict replaces stale cache evidence.
          const nowIso = new Date().toISOString();
          const vtPayload = {
            reputation: data?.data?.attributes?.reputation,
            country: data?.data?.attributes?.country,
            asn: data?.data?.attributes?.asn,
            as_owner: data?.data?.attributes?.as_owner,
            network: data?.data?.attributes?.network,
            last_analysis_stats: lastStats,
          };
          const vtStats = { malicious, suspicious, total, undetected: lastStats.undetected || 0 };
          try {
            if (existing) {
              const nextScanCount = Number(existing.scan_count || 0) + 1;
              const { error: updateError } = await supabase
                .from('vt_ip_cache')
                .update({
                  scan_count: nextScanCount,
                  last_scanned_at: nowIso,
                  vt_verdict: vtVerdict,
                  vt_stats: vtStats,
                  vt_payload: vtPayload,
                })
                .eq('ip', ioc);
              if (updateError) throw updateError;
              data._meta.cache.scanCount = nextScanCount;
              data._meta.cache.lastSeen = nowIso;
            } else {
              const { data: inserted } = await supabase
                .from('vt_ip_cache')
                .upsert({
                  ip: ioc,
                  scan_count: 1,
                  first_scanned_at: nowIso,
                  last_scanned_at: nowIso,
                  vt_verdict: vtVerdict,
                  vt_stats: vtStats,
                  vt_payload: vtPayload,
                }, { onConflict: 'ip' })
                .select('id')
                .maybeSingle();
              data._meta.cache.scanCount = 1;
              data._meta.cache.lastSeen = nowIso;
              data._meta.cache.stableId = inserted ? inserted.id || null : null;
            }
            // Clear only evidence older than this lookup. A concurrent correlation
            // may have completed while VT was in flight and must survive.
            await supabase.from('vt_ip_cache')
              .update({ corr_confidence: null, corr_payload: {} })
              .eq('ip', ioc)
              .or(`corr_payload->>correlatedAt.is.null,corr_payload->>correlatedAt.lt.${requestStartedAt}`);
          } catch {
            // ignore DB errors (do not block VT response)
          }
        } else {
          data._meta.cache = { enabled: false, reason: 'Supabase not configured' };
        }
      }

      // Keep deep-analysis snapshots current without overwriting a concurrent
      // correlation. Domain/hash requests still fetch live VT detection stats.
      if (status === 200 && data.data && (type === 'domain' || type === 'hash')) {
        const supabase = getSupabase();
        if (supabase) {
          const ttlDays = 15;
          const cutoffIso = dateMinusDaysIso(ttlDays);
          try {
            await supabase.from('vt_ioc_cache').delete().lt('first_scanned_at', cutoffIso);
          } catch {
            // ignore cleanup errors (do not block VT response)
          }

          let existing = null;
          try {
            const { data: row } = await supabase
              .from('vt_ioc_cache')
              .select('id,scan_count,last_scanned_at,first_scanned_at')
              .eq('ioc_type', type)
              .eq('ioc', ioc)
              .maybeSingle();
            existing = row || null;
          } catch {
            existing = null;
          }

          const attrs = data?.data?.attributes || {};
          const lastStats = attrs.last_analysis_stats || {};
          const malicious = lastStats.malicious || 0;
          const suspicious = lastStats.suspicious || 0;
          const total = Object.values(lastStats).reduce((a, b) => a + b, 0);
          const vtVerdict =
            malicious > 3
              ? 'malicious'
              : malicious > 0 || suspicious > 3
                ? 'suspicious'
                : total === 0
                  ? 'unknown'
                  : 'clean';

          data._meta.cache = {
            enabled: true,
            ttlDays,
            seenBefore: !!existing,
            stableId: existing ? existing.id || null : null,
            scanCount: existing ? Number(existing.scan_count || 0) : 0,
            lastSeen: existing ? existing.last_scanned_at || null : null,
          };

          const nowIso = new Date().toISOString();
          const vtStats = { malicious, suspicious, total, undetected: lastStats.undetected || 0 };
          try {
            const { data: inserted } = await supabase
              .from('vt_ioc_cache')
              .upsert({
                ioc,
                ioc_type: type,
                scan_count: Number(existing?.scan_count || 0) + 1,
                first_scanned_at: existing?.first_scanned_at || nowIso,
                last_scanned_at: nowIso,
                vt_verdict: vtVerdict,
                vt_stats: vtStats,
                vt_payload: buildVtCachePayload(type, attrs),
              }, { onConflict: 'ioc_type,ioc' })
              .select('id')
              .maybeSingle();
            data._meta.cache.scanCount = Number(existing?.scan_count || 0) + 1;
            data._meta.cache.lastSeen = nowIso;
            data._meta.cache.stableId = inserted ? inserted.id || null : null;
            await supabase.from('vt_ioc_cache')
              .update({ corr_confidence: null, corr_payload: {} })
              .eq('ioc_type', type).eq('ioc', ioc)
              .or(`corr_payload->>correlatedAt.is.null,corr_payload->>correlatedAt.lt.${requestStartedAt}`);
          } catch {
            // ignore DB errors (do not block VT response)
          }
        } else {
          data._meta.cache = { enabled: false, reason: 'Supabase not configured' };
        }
      }

      if (status === 200) res.setHeader('X-VT-Key-Used', `key-${i + 1}-of-${apiKeys.length}`);
      logApiUsage(req, {
        service: 'VirusTotal',
        ioc_type: type,
        outcome: status === 200 ? 'ok' : 'error',
        api_key: keyPrefix,
      }).catch(() => {});
      return res.status(status).json(data);
    } catch (err) {
      lastError = err;
      continue;
    }
  }

  // All keys failed: distinguish rate limit vs invalid keys vs access error
  if (badKeyCount === apiKeys.length) {
    logApiUsage(req, { service: 'VirusTotal', ioc_type: type, outcome: 'error' }).catch(() => {});
    return res.status(503).json({
      error: {
        code: 'VT_CREDENTIALS_INVALID',
        message: `All ${apiKeys.length} configured API key(s) are invalid or inactive. Check VT_API_KEY env vars.`,
      },
    });
  }

  if (quotaExceededCount > 0 && quotaExceededCount + badKeyCount === apiKeys.length) {
    const resetAt = getNextVtQuotaResetAt();
    logApiUsage(req, { service: 'VirusTotal', ioc_type: type, outcome: 'quota_exhausted' }).catch(() => {});
    return res.status(429).json({
      error: {
        code: 'VT_QUOTA_EXHAUSTED',
        message: `No usable VirusTotal API keys remain; ${quotaExceededCount} exhausted quota and ${badKeyCount} are invalid or inactive. Automatic retry disabled.`,
        retryable: false,
        ...(resetAt ? { resetAt: new Date(resetAt).toISOString() } : {}),
      },
    });
  }

  if (rateLimitedCount > 0 && rateLimitedCount + quotaExceededCount + badKeyCount === apiKeys.length) {
    logApiUsage(req, { service: 'VirusTotal', ioc_type: type, outcome: 'rate_limited' }).catch(() => {});
    res.setHeader('Retry-After', '60');
    return res.status(429).json({
      error: {
        code: 'VT_TEMPORARY_RATE_LIMIT',
        message: 'All available VirusTotal API keys are temporarily rate-limited.',
        retryable: true,
      },
    });
  }

  // Cannot access VirusTotal (network, timeout, parse error, etc.)
  const msg = lastError?.message || 'Unknown error';
  logApiUsage(req, { service: 'VirusTotal', ioc_type: type, outcome: 'error' }).catch(() => {});
  return res.status(503).json({
    error: { message: `Cannot access VirusTotal: ${msg}` },
  });
};

module.exports.cacheTtlHours = cacheTtlHours;
module.exports.isFreshCacheRow = isFreshCacheRow;
