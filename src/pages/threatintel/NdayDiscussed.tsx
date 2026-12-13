/** nday.land "discussed" board.
 *
 *  CVEs that researchers on nday's list posted about on X in the last 7 days,
 *  most-researchers first. This is a *social attention* signal, exactly like
 *  cvemon / cves.io / VulnTracker on the Trending tab: never exploitation or
 *  lifecycle evidence. The upstream status tags (KEV / PoC / analysis /
 *  disputed) are reported as upstream tags, not as our verdict.
 *
 *  Rendered in two places: embedded in the Trending tab (`compact`) and as its
 *  own tab in the CVE Intel page.
 */
import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { ExternalLink, MessageSquareText, Minus, TrendingDown, TrendingUp } from 'lucide-react';
import { Input } from '../../components/ui/Input';
import { useDataFetch } from '../../hooks/useDataFetch';
import { relativeAgo } from '../../lib/relativeTime';
import { sanitizeUrl } from '../../lib/sanitize-url';
import { AiSummaryCard } from '../../components/intel/AiSummaryCard';
import { PostAnalysisButton } from '../../components/threatintel/PostAnalysisButton';

interface NdayItem {
  id: string;
  rank: number;
  title: string;
  researchers: number;
  statuses: string[];
  trend: string;
  url: string;
}

/** /data/nday-land/index.json — mirrored by scripts/sync-nday-land.mjs. */
interface NdayIndex {
  generatedAt: string;
  upstream: { site: string; url: string; attribution: string };
  window: string;
  count: number;
  items: NdayItem[];
}

const STATUS_LABEL: Record<string, string> = {
  kev: 'KEV',
  poc: 'PoC',
  analysis: 'analysis',
  disputed: 'disputed',
};

/** Severity channel tokens carry both modes, unlike raw palette pairs. */
const STATUS_TONE: Record<string, string> = {
  kev: 'border-severity-critical/40 text-severity-critical',
  poc: 'border-severity-high/40 text-severity-high',
  analysis: 'border-severity-info/40 text-severity-info',
  disputed: 'border-line-1 text-muted',
};

type Filter = 'all' | 'kev' | 'poc' | 'rising';

const FILTERS: Array<{ id: Filter; label: string }> = [
  { id: 'all', label: 'All discussed' },
  { id: 'kev', label: 'KEV-tagged' },
  { id: 'poc', label: 'PoC-tagged' },
  { id: 'rising', label: 'Rising' },
];

function TrendIcon({ trend }: { trend: string }) {
  if (trend === 'rising')
    return <TrendingUp className="h-3.5 w-3.5 text-severity-high" aria-label="7-day trend: rising" />;
  if (trend === 'falling')
    return <TrendingDown className="h-3.5 w-3.5 text-severity-critical" aria-label="7-day trend: falling" />;
  return <Minus className="h-3.5 w-3.5 text-muted" aria-label="7-day trend: steady" />;
}

export function NdayDiscussed({ compact = false }: { compact?: boolean }) {
  const { data, loading, error } = useDataFetch<NdayIndex>({ url: '/data/nday-land/index.json', ttl: 10 * 60_000 });
  const [filter, setFilter] = useState<Filter>('all');
  const [query, setQuery] = useState('');

  const rows = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return (data?.items ?? []).filter((it) => {
      if (filter === 'kev' && !it.statuses.includes('kev')) return false;
      if (filter === 'poc' && !it.statuses.includes('poc')) return false;
      if (filter === 'rising' && it.trend !== 'rising') return false;
      if (needle && !`${it.id} ${it.title}`.toLowerCase().includes(needle)) return false;
      return true;
    });
  }, [data, filter, query]);

  const maxResearchers = useMemo(() => Math.max(1, ...(data?.items ?? []).map((i) => i.researchers)), [data]);
  const visible = compact ? rows.slice(0, 10) : rows;

  return (
    <section className="surface-card rounded-card border border-line-1 p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="flex items-center gap-1.5 text-sm font-semibold text-heading">
          <MessageSquareText className="h-4 w-4 text-accent-text" />
          nday.land — discussed
          <span className="rounded-control border border-line-1 bg-surface-100 px-1.5 py-0.5 font-mono text-micro font-normal text-muted">
            7d
          </span>
        </h2>
        <a
          href={sanitizeUrl(data?.upstream.url ?? 'https://www.nday.land/discussed')}
          target="_blank"
          rel="noopener noreferrer"
          className="text-mini text-muted underline hover:text-accent-text"
        >
          source: nday.land
        </a>
      </div>
      <p className="mt-1 text-mini text-muted">
        Researcher discussion on X over the last 7 days, most-researchers first. Upstream tags are upstream tags:
        discussion is not evidence of exploitation and never changes a lifecycle stage.
      </p>

      {!compact && (
        <div className="mt-2 flex flex-col gap-2 sm:flex-row sm:items-center">
          <div className="flex-1">
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search CVE or title…"
              aria-label="Search discussed CVEs"
              className="py-1.5"
            />
          </div>
          <div className="flex flex-wrap gap-1">
            {FILTERS.map((f) => (
              <button
                key={f.id}
                type="button"
                aria-pressed={filter === f.id}
                onClick={() => setFilter(f.id)}
                className={`rounded-control border px-2.5 py-1 text-xs font-medium transition-colors ${
                  filter === f.id
                    ? 'border-brand-500/60 bg-brand-500/10 text-brand-600 dark:text-brand-400'
                    : 'border-line-1 text-muted hover:border-brand-500/30 hover:text-heading'
                }`}
              >
                {f.label}
              </button>
            ))}
          </div>
        </div>
      )}

      <div aria-live="polite">
        {loading && !data && <p className="mt-2 text-mini font-mono text-muted">loading the discussed board…</p>}
        {error && !data && (
          <p className="mt-2 text-mini text-rose-600 dark:text-rose-400" role="alert">
            {error}
          </p>
        )}
        {data && visible.length === 0 && <p className="mt-2 text-mini text-muted">No CVEs match this filter.</p>}
        {visible.length > 0 && (
          <div className="mt-2">
            <AiSummaryCard
              surface="nday.land Discussed"
              dayKey={data?.generatedAt?.slice(0, 10)}
              requireAdmin={false}
              autoFetch={false}
              items={visible.slice(0, 20).map((it) => ({
                title: it.id,
                body: `${it.title} · ${it.researchers} researchers · ${it.statuses.join(', ')}`,
                source: 'nday.land',
              }))}
            />
          </div>
        )}
        {visible.length > 0 && (
          <ol className="mt-2 grid gap-1.5 sm:grid-cols-2">
            {visible.map((it) => (
              <li key={it.id} className="rounded-control border border-line-1 bg-surface-100 px-2 py-1.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="w-4 shrink-0 font-mono text-micro text-muted">{it.rank}</span>
                  <Link
                    to={`/threatintel/cve/${encodeURIComponent(it.id)}`}
                    className="shrink-0 font-mono text-xs font-semibold text-accent-text hover:underline"
                  >
                    {it.id}
                  </Link>
                  {it.statuses.map((s) => (
                    <span
                      key={s}
                      className={`shrink-0 rounded-control border px-1 py-0.5 font-mono text-[9px] ${STATUS_TONE[s] ?? 'border-line-1 text-muted'}`}
                      title={`upstream tag: ${s}`}
                    >
                      {STATUS_LABEL[s] ?? s}
                    </span>
                  ))}
                  <span
                    className="ml-auto flex shrink-0 items-center gap-1 font-mono text-micro text-muted"
                    title="researchers who mentioned this CVE in the last 7 days"
                  >
                    <TrendIcon trend={it.trend} />
                    {it.researchers} researchers
                  </span>
                </div>
                <p className="mt-1 line-clamp-2 text-mini text-body" title={it.title}>
                  {it.title}
                </p>
                <div className="mt-1 h-1 w-full rounded-full bg-track" aria-hidden="true">
                  <div
                    className="h-1 rounded-full bg-accent-text/60"
                    style={{ width: `${Math.max(4, Math.round((it.researchers / maxResearchers) * 100))}%` }}
                  />
                </div>
                <div className="mt-1 flex items-center gap-3 text-micro text-muted">
                  <a
                    href={sanitizeUrl(it.url)}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 hover:text-accent-text"
                  >
                    upstream <ExternalLink className="h-3 w-3" />
                  </a>
                  <span className="ml-auto">
                    <PostAnalysisButton
                      compact
                      title={it.id}
                      description={`${it.title} - ${it.researchers} researchers in the last 7 days - upstream tags: ${it.statuses.join(', ')}`}
                      source="nday.land"
                    />
                  </span>
                </div>
              </li>
            ))}
          </ol>
        )}
        {data && (
          <p className="mt-2 text-micro text-muted">
            Snapshot {relativeAgo(data.generatedAt)} · {data.count} CVEs in the 7-day window
            {visible.length !== rows.length ? ` · showing ${visible.length} of ${rows.length}` : ''}
          </p>
        )}
      </div>
    </section>
  );
}

export default NdayDiscussed;
