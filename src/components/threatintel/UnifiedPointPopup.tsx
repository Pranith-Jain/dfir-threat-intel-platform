import { ExternalLink, Link2, ShieldAlert } from 'lucide-react';
import { Modal } from '../ui/Modal';
import { PostAnalysisButton } from './PostAnalysisButton';
import { severityColor } from './cti/geo';
import type { UnifiedEvent } from '../../lib/unified-globe';
import type { DetailSignal, UnifiedDetail } from '../../lib/unified-globe-detail';

const KIND_LABEL: Record<DetailSignal['kind'], string> = {
  breach: 'Breach',
  ransomware: 'Ransomware',
  cve: 'Exploited CVE',
  trending: 'Trending',
  patch: 'Patch now',
  context: 'Context',
};

const KIND_TONE: Record<DetailSignal['kind'], string> = {
  breach: 'border-rose-500/30 bg-rose-500/5 text-rose-700 dark:text-rose-300',
  ransomware: 'border-orange-500/30 bg-orange-500/5 text-orange-700 dark:text-orange-300',
  cve: 'border-amber-500/30 bg-amber-500/5 text-amber-700 dark:text-amber-300',
  trending: 'border-sky-500/30 bg-sky-500/5 text-sky-700 dark:text-sky-300',
  patch: 'border-emerald-500/30 bg-emerald-500/5 text-emerald-700 dark:text-emerald-300',
  context: 'border-line-1 bg-surface-200 text-muted',
};

function ago(ts: number | undefined): string {
  if (!ts) return '';
  const h = Math.max(0, Math.round((Date.now() - ts) / 3600_000));
  return h < 1 ? 'just now' : h < 24 ? `${h}h ago` : `${Math.round(h / 24)}d ago`;
}

/**
 * The rich popup opened when a globe point is clicked. Pulls facts from the
 * clicked UnifiedEvent and joins breach / ransomware / CVE / trending signals
 * assembled by buildUnifiedDetail. All content is factual metadata plus deep
 * links, never upstream prose.
 */
export function UnifiedPointPopup({
  event,
  detail,
  onClose,
  onAnalyze,
}: {
  event: UnifiedEvent | null;
  detail: UnifiedDetail | null;
  onClose: () => void;
  onAnalyze: (event: UnifiedEvent) => void;
}): JSX.Element {
  const open = !!event && !!detail;
  const groups: Array<DetailSignal['kind']> = ['breach', 'ransomware', 'cve', 'trending', 'patch', 'context'];

  return (
    <Modal open={open} onClose={onClose} title={event?.title ?? 'Event detail'} size="xl">
      {event && detail && (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="inline-flex items-center gap-1.5 rounded-control border border-line-1 bg-surface-200 px-2 py-1 text-muted">
              <span className="h-2 w-2 rounded-full" style={{ background: severityColor(event.severity) }} />
              {event.severity}
            </span>
            <span className="rounded-control border border-line-1 px-2 py-1 text-muted">{event.category}</span>
            <span className="rounded-control border border-line-1 px-2 py-1 text-muted">{event.surface}</span>
            {detail.freshness.stale && (
              <span className="inline-flex items-center gap-1 rounded-control border border-amber-500/30 bg-amber-500/10 px-2 py-1 text-amber-700 dark:text-amber-300">
                <ShieldAlert size={12} /> sources {Math.round(detail.freshness.ageHours)}h old
              </span>
            )}
            {detail.corroboration > 1 && (
              <span className="rounded-control border border-cyan-500/30 bg-cyan-500/10 px-2 py-1 text-cyan-700 dark:text-cyan-300">
                corroborated ×{detail.corroboration}
              </span>
            )}
            <span className="ml-auto text-muted">{ago(event.ts)}</span>
          </div>

          <p className="text-sm leading-relaxed text-body">{event.detail}</p>

          {detail.cves.length > 0 && (
            <div>
              <p className="text-micro font-mono uppercase tracking-wider text-muted mb-1.5">Related CVEs</p>
              <div className="flex flex-wrap gap-1.5">
                {detail.cves.slice(0, 12).map((id) => (
                  <a
                    key={id}
                    href={`/threatintel/cve/${encodeURIComponent(id)}`}
                    className="rounded-control border border-amber-500/30 bg-amber-500/5 px-2 py-0.5 font-mono text-xs text-amber-700 hover:border-amber-400 dark:text-amber-300"
                  >
                    {id}
                  </a>
                ))}
              </div>
            </div>
          )}

          <div className="grid gap-4 md:grid-cols-2">
            <section className="rounded-card border border-line-1 bg-surface-200 p-4">
              <h3 className="text-sm font-semibold text-heading mb-2">Facts</h3>
              <dl className="space-y-1.5 text-xs">
                {detail.facts.map((f, i) => (
                  <div key={`${f.label}-${i}`} className="flex justify-between gap-3 border-b border-line-1 pb-1.5">
                    <dt className="text-muted shrink-0">{f.label}</dt>
                    <dd className="text-right text-body break-words">{f.value}</dd>
                  </div>
                ))}
                <div className="flex justify-between gap-3">
                  <dt className="text-muted">Coordinates</dt>
                  <dd className="font-mono text-body">
                    {event.lat.toFixed(2)}, {event.lng.toFixed(2)}
                  </dd>
                </div>
              </dl>
            </section>

            <section className="rounded-card border border-line-1 bg-surface-200 p-4">
              <h3 className="text-sm font-semibold text-heading mb-2">Sources &amp; pivots</h3>
              <div className="flex flex-wrap gap-1.5">
                {detail.sources.map((s) => (
                  <a
                    key={s.url}
                    href={s.url}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 rounded-control border border-line-1 px-2 py-1 text-xs text-accent-text hover:border-brand-400"
                  >
                    <ExternalLink size={11} /> {s.label}
                    {s.primary && (
                      <span className="text-[9px] uppercase text-emerald-600 dark:text-emerald-400">primary</span>
                    )}
                  </a>
                ))}
                {detail.sources.length === 0 && <p className="text-xs text-muted">No source links on this record.</p>}
              </div>
              <div className="mt-4 flex flex-wrap gap-2">
                <PostAnalysisButton title={event.title} description={event.detail} source={event.url} compact />
                <button
                  onClick={() => onAnalyze(event)}
                  className="rounded-control border border-line-1 px-3 py-1.5 text-xs text-muted hover:text-heading"
                >
                  Full analysis
                </button>
              </div>
            </section>
          </div>

          <section>
            <div className="flex items-center justify-between mb-2">
              <h3 className="text-sm font-semibold text-heading">Signals from active sources</h3>
              <span className="text-xs text-muted">{detail.signals.length} related records</span>
            </div>
            <div className="space-y-4">
              {groups.map((kind) => {
                const rows = detail.signals.filter((s) => s.kind === kind);
                if (!rows.length) return null;
                return (
                  <div key={kind}>
                    <div className="flex items-center gap-2 mb-1.5">
                      <span
                        className={`rounded-control border px-2 py-0.5 text-[10px] font-mono uppercase ${KIND_TONE[kind]}`}
                      >
                        {KIND_LABEL[kind]}
                      </span>
                      <span className="text-[10px] text-muted">{rows.length}</span>
                    </div>
                    <div className="space-y-1.5">
                      {rows.slice(0, 4).map((s) => (
                        <div key={s.id} className="rounded-card border border-line-1 bg-surface-100 p-3">
                          <div className="flex items-start gap-2">
                            <div className="min-w-0 flex-1">
                              <p className="text-xs font-semibold text-heading truncate">{s.title}</p>
                              <p className="text-xs text-muted mt-0.5 line-clamp-2">{s.detail}</p>
                              <div className="flex flex-wrap items-center gap-2 mt-1.5 text-[10px] text-muted">
                                <span>{s.source}</span>
                                {s.score && <span className="text-amber-600 dark:text-amber-400">{s.score}</span>}
                                {s.ts && <span>{ago(s.ts)}</span>}
                              </div>
                            </div>
                            {s.url && (
                              <a
                                href={s.url}
                                target="_blank"
                                rel="noreferrer"
                                className="text-muted hover:text-brand-500"
                                title="Open original source"
                              >
                                <Link2 size={13} />
                              </a>
                            )}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                );
              })}
              {detail.signals.length === 0 && (
                <p className="rounded-card border border-dashed border-line-1 p-4 text-xs text-muted">
                  No cross-source records matched this point yet. The original source link above is still available.
                </p>
              )}
            </div>
          </section>
        </div>
      )}
    </Modal>
  );
}
