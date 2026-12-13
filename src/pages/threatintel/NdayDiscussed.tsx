/** nday.land "discussed" board.
 *
 *  CVEs that researchers on nday's list posted about on X in the last 7 days,
 *  most-researchers first. This is a *social attention* signal, exactly like
 *  cvemon / cves.io / VulnTracker on the Trending tab — never exploitation or
 *  lifecycle evidence. The upstream status tags (KEV / PoC / analysis /
 *  disputed) are reported as upstream tags, not as our verdict.
 *
 *  Rendered in two places: embedded in the Trending tab (`compact`) and as its
 *  own tab in the CVE Intel page.
 */
import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { ExternalLink, MessageSquareText, Minus, Search, TrendingDown, TrendingUp } from 'lucide-react';
import { useDataFetch } from '../../hooks/useDataFetch';
import { relativeAgo } from '../../lib/relativeTime';
import { sanitizeUrl } from '../../lib/sanitize-url';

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

const STATUS_TONE: Record<string, string> = {
  kev: 'border-rose-500/40 text-rose-600 dark:text-rose-400',
  poc: 'border-amber-500/40 text-amber-600 dark:text-amber-400',
  analysis: 'border-sky-500/40 text-sky-600 dark:text-sky-400',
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
    return (
      <TrendingUp className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" aria-label="7-day trend: rising" />
    );
  if (trend === 'falling')
    return <TrendingDown className="h-3.5 w-3.5 text-rose-600 dark:text-rose-400" aria-label="7-day trend: falling" />;
  return <Minus className="h-3.5 w-3.5 text-muted" aria-label="7-day trend: steady" />;
}

export function NdayDiscussed({ compact = false }: { compact?: boolean }) {
  const { data } = useDataFetch<NdayIndex>({ url: '/data/nday-land/index.json', ttl: 10 * 60_000 });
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
    <section className="surface-card rounded-lg border border-line-1 p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="flex items-center gap-1.5 text-sm font-semibold text-heading">
          <MessageSquareText className="h-4 w-4 text-violet-500" />
          nday.land — discussed
          <span className="rounded border border-line-1 bg-surface-100 px-1.5 py-0.5 text-[10px] font-mono font-normal text-muted">
            7d
          </span>
        </h2>
        <a
          href={sanitizeUrl(data?.upstream.url ?? 'https://www.nday.land/discussed')}
          target="_blank"
          rel="noopener noreferrer"
          className="text-[11px] text-muted underline hover:text-accent"
        >
          source: nday.land
        </a>
      </div>
      <p className="mt-1 text-[11px] text-muted">
        Researcher discussion on X over the last 7 days, most-researchers first. Upstream tags are upstream tags —
        discussion is not evidence of exploitation and never changes a lifecycle stage.
      </p>

      {!compact && (
        <div className="mt-2 flex flex-col gap-2 sm:flex-row sm:items-center">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search CVE or title…"
              className="w-full rounded border border-line-1 bg-surface px-8 py-1.5 text-sm outline-none focus:border-accent"
            />
          </div>
          <div className="flex flex-wrap gap-1">
            {FILTERS.map((f) => (
              <button
                key={f.id}
                type="button"
                aria-pressed={filter === f.id}
                onClick={() => setFilter(f.id)}
                className={`rounded border px-2.5 py-1 text-xs font-medium transition-colors ${
                  filter === f.id
                    ? 'border-accent/40 bg-accent/15 text-accent'
                    : 'border-line-1 text-muted hover:text-ink'
                }`}
              >
                {f.label}
              </button>
            ))}
          </div>
        </div>
      )}

      <ol className="mt-2 grid gap-1.5 sm:grid-cols-2">
        {visible.map((it) => (
          <li key={it.id} className="rounded border border-line-1 bg-surface-100 px-2 py-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className="w-4 shrink-0 font-mono text-[10px] text-muted">{it.rank}</span>
              <Link
                to={`/threatintel/cve/${encodeURIComponent(it.id)}`}
                className="shrink-0 font-mono text-xs font-semibold text-sky-600 hover:underline dark:text-sky-400"
              >
                {it.id}
              </Link>
              {it.statuses.map((s) => (
                <span
                  key={s}
                  className={`shrink-0 rounded border px-1 py-0.5 text-[9px] font-mono ${STATUS_TONE[s] ?? 'border-line-1 text-muted'}`}
                  title={`upstream tag: ${s}`}
                >
                  {STATUS_LABEL[s] ?? s}
                </span>
              ))}
              <span
                className="ml-auto flex shrink-0 items-center gap-1 font-mono text-[10px] text-muted"
                title="researchers who mentioned this CVE in the last 7 days"
              >
                <TrendIcon trend={it.trend} />
                {it.researchers} researchers
              </span>
            </div>
            <p className="mt-1 line-clamp-2 text-[11px] text-body" title={it.title}>
              {it.title}
            </p>
            <div className="mt-1 h-1 w-full rounded bg-surface-200" aria-hidden="true">
              <div
                className="h-1 rounded bg-violet-500/60"
                style={{ width: `${Math.max(4, Math.round((it.researchers / maxResearchers) * 100))}%` }}
              />
            </div>
            <div className="mt-1 flex items-center gap-3 text-[10px] text-muted">
              <a
                href={sanitizeUrl(it.url)}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 hover:text-accent"
              >
                upstream <ExternalLink className="h-3 w-3" />
              </a>
            </div>
          </li>
        ))}
      </ol>

      {data && (
        <p className="mt-2 text-[10px] text-muted">
          Snapshot {relativeAgo(data.generatedAt)} · {data.count} CVEs in the 7-day window
          {visible.length !== rows.length ? ` · showing ${visible.length} of ${rows.length}` : ''}
        </p>
      )}
    </section>
  );
}

export default NdayDiscussed;
