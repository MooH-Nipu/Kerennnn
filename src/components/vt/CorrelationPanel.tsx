import { useState, useEffect } from 'react';
import { confClass, operationalVerdict } from '../../lib/ioc';
import { Spinner } from '../shared/Spinner';
import type { RiskFactor, RiskSeverity, IocType, CorrelationScoring, CorrelationSource } from '../../types/vt';

type Source = CorrelationSource;

interface CorrData {
  type?: IocType;
  confidence: number;
  verdict?: string;
  scoring?: CorrelationScoring;
  sources?: Source[];
  riskFactors?: RiskFactor[];
  baselineConfidence?: number | null;
  floor?: number;
  bonus?: number;
  error?: string;
}

const SEVERITY_LABEL: Record<RiskSeverity, string> = {
  high: 'HIGH',
  med: 'MED',
  low: 'LOW',
};

interface Props {
  loading: boolean;
  data: CorrData | null;
}

function sourceVerdict(s: Source): string {
  if (s.skipped) return 'skipped';
  if (s.error)   return 'error';
  if (s.verdict === 'clean' && ['AlienVault OTX', 'Abuse.ch'].includes(s.source) && s.score === 0) return 'no_hit';
  if (s.verdict) return s.verdict;
  // Context sources (e.g. Enrichment / RDAP+GeoIP) have data but no verdict.
  if (s.meta && Object.keys(s.meta).length > 0) return 'context';
  return 'unknown';
}

export function CorrelationPanel({ loading, data }: Props) {
  const [expandedSources, setExpandedSources] = useState<Set<string>>(new Set());
  const [lightboxSrc, setLightboxSrc] = useState<string | null>(null);

  useEffect(() => {
    if (!lightboxSrc) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setLightboxSrc(null); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [lightboxSrc]);

  const toggleSource = (name: string) => {
    setExpandedSources(prev => {
      const next = new Set(prev);
      if (next.has(name)) next.delete(name); else next.add(name);
      return next;
    });
  };

  if (loading) {
    return (
      <div className="corr-panel">
        <div className="corr-loading">
          <Spinner size={14} /> Loading threat intel…
        </div>
      </div>
    );
  }

  if (!data) return null;

  if (data.error) {
    return (
      <div className="corr-panel">
        <div className="corr-loading" style={{ color: 'var(--red)' }}>⚠ {data.error}</div>
      </div>
    );
  }

  const cls = confClass(data.confidence);
  const label = data.verdict === 'PRIVATE' ? 'PRIVATE' : operationalVerdict({ label: 'UNKNOWN', cls: 'verdict-unknown' }, data.confidence, data.sources, data.verdict, data.type).label;
  const barColor =
    data.confidence >= 70 ? 'var(--red)' :
    data.confidence >= 40 ? 'var(--orange)' :
    data.confidence >= 15 ? 'var(--yellow)' :
    'var(--green)';

  return (
    <div className="corr-panel">
      <div className="corr-header">
        <span className="corr-title">Threat Intelligence</span>
        <span className={`corr-badge ${cls}`}>{label}</span>
        <span className="corr-score" title="Auxiliary policy risk score, not a probability; positive VT evidence can raise the verdict">Risk score {data.confidence}/100</span>
      </div>

      {data.confidence > 0 && <div className="corr-bar-bg">
        <div
          className="corr-bar-fill"
          style={{ width: `${Math.min(data.confidence, 100)}%`, background: barColor }}
        />
      </div>}

      {data.scoring?.coverage?.warnings.map(warning => (
        <div className="corr-coverage" role="note" key={warning}>{warning}</div>
      ))}

      {data.riskFactors && data.riskFactors.length > 0 && (
        <div className="risk-factors-section">
          <div className="risk-factors-title">Why this verdict</div>
          <div className="risk-factors-list">
            {data.riskFactors.map((f, idx) => (
              <span key={idx} className={`risk-chip risk-chip-${f.severity}`} title={f.source}>
                <span className="risk-chip-sev">{SEVERITY_LABEL[f.severity]}</span>
                <span className="risk-chip-msg">{f.message}</span>
              </span>
            ))}
          </div>
        </div>
      )}

      {(data.sources ?? []).map((src, i) => {
        const verdict = sourceVerdict(src);
        const expanded = expandedSources.has(src.source);
        const hasMeta = !!src.meta && Object.keys(src.meta).length > 0;
        const isExpandable = !src.skipped && !src.error && hasMeta;

        return (
          <div className="source-row" key={i}>
            <div
              className={`source-row-main${isExpandable ? ' source-row-main--clickable' : ''}`}
              role={isExpandable ? 'button' : undefined}
              tabIndex={isExpandable ? 0 : undefined}
              aria-expanded={isExpandable ? expanded : undefined}
              onClick={isExpandable ? () => toggleSource(src.source) : undefined}
              onKeyDown={isExpandable ? event => {
                if (event.key === 'Enter' || event.key === ' ') {
                  event.preventDefault();
                  toggleSource(src.source);
                }
              } : undefined}
            >
              {isExpandable
                ? <span className={`source-chevron${expanded ? ' open' : ''}`}>›</span>
                : <span className="source-chevron-placeholder" />
              }
              <span className="source-name">{src.source}</span>
              <span className={`source-verdict sv-${verdict.toLowerCase().replace(/[^a-z]/g, '_')}`}>
                {verdict === 'lowrisk' ? 'LOW RISK' : verdict === 'no_hit' ? 'NO HIT' : verdict.toUpperCase()}
              </span>
            </div>
            {expanded && hasMeta && (
              <div className="source-meta">
                {Object.entries(src.meta!).map(([k, v]) => (
                  <div key={k} className="source-meta-item">
                    <span className="source-meta-key">{k}</span>
                    {k.toLowerCase() === 'screenshot' && typeof v === 'string' && v.startsWith('http') ? (
                      <>
                        <img
                          src={v}
                          alt="URLScan screenshot — click to enlarge"
                          className="source-screenshot"
                          loading="lazy"
                          role="button"
                          tabIndex={0}
                          onClick={() => setLightboxSrc(v)}
                          onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setLightboxSrc(v); } }}
                        />
                        <a href={v} target="_blank" rel="noopener noreferrer" className="source-screenshot-link">Open full size ↗</a>
                      </>
                    ) : (
                      <span className="source-meta-val">{v}</span>
                    )}
                  </div>
                ))}
              </div>
            )}
            {src.source === 'AbuseIPDB' && !src.error && !src.skipped && (
              <details className="abuse-comments">
                <summary>AbuseIPDB comments{src.reports ? ` (${src.reports.length})` : ''}</summary>
                <p className="abuse-comments-note">Community reports · last 90 days · context only, no extra score.</p>
                {!src.reports ? (
                  <p>Comments unavailable in this result. Run a fresh scan after the cache expires.</p>
                ) : src.reports.length === 0 ? (
                  <p>{Number(src.meta?.['Total Reports']) > 0 ? 'No comment text returned by AbuseIPDB.' : 'No reports returned by AbuseIPDB for the last 90 days.'}</p>
                ) : (
                  <ol>
                    {src.reports.map((report, index) => (
                      <li key={index}>
                        {report.reportedAt ? <time dateTime={report.reportedAt}>{report.reportedAt.slice(0, 10)}</time> : <span>Date unavailable</span>}
                        <p className="abuse-comment-text">{report.comment}</p>
                        {report.truncated && <span className="abuse-comments-note">Comment shortened to 2000 characters.</span>}
                      </li>
                    ))}
                  </ol>
                )}
                {src.reportsTruncated && <p className="abuse-comments-note">Showing a limited sample of recent comments, not every report.</p>}
              </details>
            )}
            {src.detail && !expanded && (
              <div className="source-detail">{src.detail}</div>
            )}
            {src.error && (
              <div className="source-error-detail">{src.error}</div>
            )}
          </div>
        );
      })}
      {lightboxSrc && (
        <div
          className="screenshot-lightbox"
          role="dialog"
          aria-modal="true"
          aria-label="Screenshot preview"
          onClick={() => setLightboxSrc(null)}
        >
          <img src={lightboxSrc} alt="URLScan screenshot full size" onClick={e => e.stopPropagation()} />
          <button type="button" className="screenshot-lightbox-close" onClick={() => setLightboxSrc(null)} aria-label="Close">✕</button>
        </div>
      )}
    </div>
  );
}
