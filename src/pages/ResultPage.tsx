import { useEffect, useState } from 'react';

import { api } from '../lib/api';
import { calcVerdict, countryFlag, confClass, operationalVerdict, privateVerdict, hashLabel, resolveCountry } from '../lib/ioc';
import type { CorrelationResult } from '../types/vt';
import { isPrivateIp } from '../lib/ipscope.mjs';
import { DetectionBar } from '../components/vt/DetectionBar';
import { CorrelationPanel } from '../components/vt/CorrelationPanel';
import { Spinner } from '../components/shared/Spinner';
import '../styles/ui-improvements.css';

type IocType = 'ip' | 'domain' | 'hash';

interface CacheRow {
  ip?: string;           // present on legacy vt_ip_cache rows
  ioc?: string;          // present on vt_ioc_cache rows; by-id also backfills it for IPs
  ioc_type?: IocType;    // 'ip' for vt_ip_cache rows (backfilled by the endpoint)
  vt_verdict: string | null;
  vt_stats: Record<string, number> | null;
  vt_payload: Record<string, unknown> | null;
  corr_confidence: number | null;
  corr_payload: Record<string, unknown> | null;
  first_scanned_at: string;
}

// The persisted correlation payload (api/correlate.js response shape).
type CorrPayload = Partial<CorrelationResult>;

const TYPE_NOUN: Record<IocType, string> = { ip: 'IP', domain: 'Domain', hash: 'File' };
const VT_PATH: Record<IocType, string> = { ip: 'ip-address', domain: 'domain', hash: 'file' };

function buildTakeaway(type: IocType): Record<string, { title: string; body: string }> {
  const noun = TYPE_NOUN[type];
  const subject = type === 'hash' ? 'This file' : `This ${noun}`;
  return {
    malicious: {
      title: `${subject} is flagged as malicious`,
      body: `Threat intelligence flagged this indicator as malicious under the risk policy. Review conflicting or single-source evidence before blocking; investigate related connections or activity.`,
    },
    suspicious: {
      title: `${subject} looks suspicious`,
      body: `This indicator shows signs of suspicious activity. Investigate further before taking any blocking action.`,
    },
    'low risk': {
      title: `${subject} has low-risk signals`,
      body: `Monitor this indicator and validate surrounding context before escalation. Low risk is not the same as confirmed clean.`,
    },
    private: {
      title: `${subject} is a private address`,
      body: `Private or reserved address space is not routable on the internet, so there is no public reputation to score. A PRIVATE verdict means the indicator was never assessed against internet threat intel — treat it as internal context, not as clean.`,
    },
    clean: {
      title: `${subject} appears clean`,
      body: `No AV engine flagged this indicator as harmful. Stay alert and keep monitoring related activity.`,
    },
    unknown: {
      title: `${subject} has no reliable verdict`,
      body: `No reliable threat-intelligence verdict is available yet. Do not treat this indicator as clean; gather more evidence or retry later.`,
    },
  };
}

const fmtUnix = (u: unknown) =>
  typeof u === 'number' ? new Date(u * 1000).toLocaleDateString('en-GB') : '—';

/** Per-type meta grid rows: [label, value, colorClass]. */
function buildMetaRows(
  type: IocType,
  stats: Record<string, number>,
  attrs: Record<string, unknown>,
  flag: string,
  ctry: string,
): Array<[string, string, string]> {
  const mal = stats.malicious ?? 0;
  const sus = stats.suspicious ?? 0;
  const common: Array<[string, string, string]> = [
    ['Malicious', String(mal), mal > 0 ? 'red' : 'green'],
    ['Suspicious', String(sus), sus > 0 ? 'yellow' : ''],
    ['Undetected', String(stats.undetected ?? 0), ''],
  ];
  const rep = attrs.reputation !== undefined ? String(attrs.reputation) : '—';

  if (type === 'domain') {
    const cats =
      Object.values((attrs.categories as Record<string, string>) ?? {}).slice(0, 3).join(', ') || '—';
    return [
      ...common,
      ['Registrar', String(attrs.registrar ?? '—'), 'purple'],
      ['Created', fmtUnix(attrs.creation_date), 'cyan'],
      ['Updated', fmtUnix(attrs.last_update_date), ''],
      ['Categories', cats, ''],
      ['Reputation', rep, ''],
    ];
  }

  if (type === 'hash') {
    const names = ((attrs.names as string[] | undefined) ?? []).slice(0, 3).join(', ') || '—';
    const size = typeof attrs.size === 'number' ? (attrs.size / 1024).toFixed(1) + ' KB' : '—';
    const ftype = String(attrs.type_description ?? attrs.magic ?? '—');
    return [
      ...common,
      ['File Type', ftype, 'purple'],
      ['Size', size, ''],
      ['File Names', names, ''],
      ['First Seen', fmtUnix(attrs.first_submission_date), 'cyan'],
      ['Last Scan', fmtUnix(attrs.last_analysis_date), ''],
    ];
  }

  // ip
  return [
    ...common,
    ['Country', (flag ? flag + ' ' : '') + (ctry || '—'), 'cyan'],
    ['ASN', attrs.asn ? 'AS' + String(attrs.asn) : '—', 'purple'],
    ['AS Owner', String(attrs.as_owner ?? '—'), ''],
    ['Network', String(attrs.network ?? '—'), ''],
    ['Reputation', rep, ''],
  ];
}

export function ResultPage({ id }: { id: string }) {
  const [data, setData] = useState<CacheRow | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!id) { setError('Invalid ID.'); setLoading(false); return; }
    api.ipCache.byId(id)
      .then(res => {
        // by-id returns { ok, item }
        const row = (res as { item?: CacheRow }).item ?? null;
        if (!row) throw new Error('Data not found.');
        setData(row);
      })
      .catch(err => setError(err instanceof Error ? err.message : String(err)))
      .finally(() => setLoading(false));
  }, [id]);

  if (loading) return (
    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', minHeight: '100vh', background: 'var(--bg-base)', color: 'var(--text-muted)' }}>
      <Spinner size={32} />
    </div>
  );

  if (error || !data) return (
    <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', minHeight: '100vh', background: 'var(--bg-base)', color: 'var(--text-muted)', gap: '1rem' }}>
      <div style={{ color: 'var(--red)', fontSize: '1rem' }}>{error ?? 'Data not found.'}</div>
      <a href="/" style={{ color: 'var(--accent,var(--accent))', textDecoration: 'none', fontSize: '0.85rem' }}>← Back to app</a>
    </div>
  );

  const type: IocType = data.ioc_type ?? 'ip';
  const iocValue = data.ioc ?? data.ip ?? '';

  const stats = data.vt_stats ?? {};
  const mal = stats.malicious ?? 0;
  const sus = stats.suspicious ?? 0;
  const total = Object.values(stats).reduce((a, b) => a + b, 0);
  const vtVerdict = calcVerdict(mal, sus, total);

  // vt_payload is stored FLAT (the attribute subset), not nested under data.attributes.
  const vtAttrs = (data.vt_payload as Record<string, unknown> | null) ?? {};

  // Persisted correlation breakdown (sources + risk factors + scoring math).
  const corr = (data.corr_payload && typeof data.corr_payload === 'object')
    ? data.corr_payload as CorrPayload
    : null;

  const country = type === 'ip' ? resolveCountry(vtAttrs.country, corr?.sources) : '';
  const flag = country ? countryFlag(country) : '';
  const ctry = country;
  const metaRows = buildMetaRows(type, stats, vtAttrs, flag, ctry);

  const badgeCls = type === 'ip' ? 'badge-ip' : type === 'domain' ? 'badge-domain' : 'badge-hash';
  const badgeLabel = type === 'ip' ? 'IP ADDRESS' : type === 'domain' ? 'DOMAIN' : hashLabel(iocValue.length);

  const hasCorr = !!corr && (typeof corr.confidence === 'number' || (Array.isArray(corr.sources) && corr.sources.length > 0));
  const enrichment = corr?.sources?.find(s => s.source === 'Enrichment')?.meta ?? null;

  const corrConfidence = typeof corr?.confidence === 'number' ? corr.confidence : data.corr_confidence;
  const currentScoring = corr?.scoring?.version === 7;
  const v = privateVerdict(isPrivateIp(iocValue), currentScoring
    ? operationalVerdict(vtVerdict, corrConfidence, corr?.sources, corr?.verdict, type)
    : { label: 'UNKNOWN', cls: 'verdict-unknown' });
  const vKey = v.label.toLowerCase();
  const takeaway = buildTakeaway(type)[vKey] ?? buildTakeaway(type).unknown;

  // Fallback for legacy rows scanned before correlation was persisted.
  const corrConf = data.corr_confidence;
  const corrLabel = v.label;
  const corrCls = confClass(corrConf ?? null);

  return (
    <div style={{ minHeight: '100vh', background: 'var(--bg-base)', padding: '2rem 1rem' }}>
      <div style={{ maxWidth: 780, margin: '0 auto' }}>
        {/* Back link */}
        <a href="/" style={{ color: 'var(--text-muted)', textDecoration: 'none', fontSize: '0.8rem', display: 'inline-block', marginBottom: '1.5rem' }}>
          ← Charlie kerennnn
        </a>

        {/* IOC header */}
        <div className="vt-card" style={{ marginBottom: '0.75rem' }}>
          <div className="vt-card-header" style={{ cursor: 'default' }}>
            <span className={`vt-type-badge ${badgeCls}`}>{badgeLabel}</span>
            <span className="vt-ioc-val">{iocValue}</span>
            {flag && <span className="ctry-badge">{flag} {ctry}</span>}
            <span className={`verdict ${v.cls}`}>● {v.label}</span>
          </div>
          <div className="vt-card-body">
            {total > 0 ? <DetectionBar malicious={mal} suspicious={sus} total={total} /> : <div className="vt-error-box">VT: UNAVAILABLE — no engine evidence.</div>}

            <div className="meta-grid" style={{ marginTop: '0.75rem' }}>
              {metaRows.map(([k, val, cls], i) => (
                <div className="meta-item" key={i}>
                  <div className="mk">{k}</div>
                  <div className={`mv${cls ? ' ' + cls : ''}`}>{total === 0 && ['Malicious', 'Suspicious', 'Undetected'].includes(k) ? '—' : val}</div>
                </div>
              ))}
            </div>

            <a className="vt-open-link" href={`https://www.virustotal.com/gui/${VT_PATH[type]}/${iocValue}`} target="_blank" rel="noopener">
              ↗ Open in VirusTotal
            </a>
          </div>
        </div>

        {/* Threat intel — full breakdown (sources + why this verdict) + scoring math */}
        {hasCorr ? (
          <div className="vt-card" style={{ marginBottom: '0.75rem' }}>
            <div className="vt-card-body" style={{ borderTop: 'none' }}>
              <CorrelationPanel loading={false} data={{ ...corr, type, verdict: v.label } as Parameters<typeof CorrelationPanel>[0]['data']} />
              {!currentScoring && <div className="corr-coverage" role="note">Stale scoring methodology. Scan this IOC again before relying on this verdict.</div>}

              {typeof corr!.confidence === 'number' && (
                <div className="score-breakdown">
                  <div className="score-breakdown-title">Score Breakdown</div>
                  <div className="score-breakdown-grid">
                    <div className="sb-item"><span className="sb-k">Baseline (auxiliary)</span><span className="sb-v">{corr!.baselineConfidence ?? '—'}</span></div>
                    <div className="sb-item"><span className="sb-k">Risk floor</span><span className="sb-v">{corr!.floor ?? 0}</span></div>
                    <div className="sb-item"><span className="sb-k">Factor bonus</span><span className="sb-v">+{corr!.bonus ?? 0}</span></div>
                    <div className="sb-item"><span className="sb-k">Risk score</span><span className="sb-v sb-final">{corr!.confidence}/100</span></div>
                  </div>
                  <div className="score-breakdown-formula">
                    Policy risk score, not a probability. Source evidence sets the verdict; context cannot create a malicious verdict alone.
                  </div>
                </div>
              )}
            </div>
          </div>
        ) : corrConf !== null && (
          <div className="vt-card" style={{ marginBottom: '0.75rem' }}>
            <div className="vt-card-body" style={{ borderTop: 'none' }}>
              <div className="corr-header">
                <span className="corr-title">Threat Intelligence</span>
                <span className={`corr-badge ${corrCls}`}>{corrLabel}</span>
                <span className="corr-score">Risk {corrConf}/100 (legacy)</span>
              </div>
              <div className="corr-bar-bg" style={{ marginBottom: 0 }}>
                <div className="corr-bar-fill" style={{
                  width: `${Math.min(corrConf, 100)}%`,
                  background: corrConf >= 70 ? 'var(--red)' : corrConf >= 40 ? 'var(--orange)' : corrConf >= 15 ? 'var(--yellow)' : 'var(--green)',
                }} />
              </div>
            </div>
          </div>
        )}

        {/* Enrichment highlight (RDAP / GeoIP) */}
        {enrichment && Object.keys(enrichment).length > 0 && (
          <div className="vt-card" style={{ marginBottom: '0.75rem' }}>
            <div className="vt-card-body" style={{ borderTop: 'none' }}>
              <div className="score-breakdown-title">Enrichment · RDAP / GeoIP</div>
              <div className="meta-grid" style={{ marginTop: '0.5rem' }}>
                {Object.entries(enrichment).filter(([k]) => k !== 'GeoSource').map(([k, val]) => (
                  <div className="meta-item" key={k}>
                    <div className="mk">{k}</div>
                    <div className="mv">{String(val)}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* Educational takeaway */}
        <div className="vt-card">
          <div className="vt-card-body" style={{ borderTop: 'none' }}>
            <div style={{ fontSize: '0.75rem', fontFamily: 'Syne,sans-serif', fontWeight: 600, textTransform: 'uppercase', letterSpacing: '0.05em', color: 'var(--text-muted)', marginBottom: '0.5rem' }}>
              Recommendation
            </div>
            <div style={{ fontFamily: 'Syne,sans-serif', fontWeight: 700, fontSize: '0.95rem', color: 'var(--text-primary,var(--text-pri))', marginBottom: '0.375rem' }}>
              {takeaway.title}
            </div>
            <div style={{ fontSize: '0.82rem', color: 'var(--text-secondary,var(--text-sec))', lineHeight: 1.6 }}>
              {takeaway.body}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
