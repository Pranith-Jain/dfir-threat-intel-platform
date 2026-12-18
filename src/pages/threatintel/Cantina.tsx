/** Cantina Intel — maintainer-published advisories before GitHub review.
 *
 *  Mirrors the seven public Atom feeds documented at
 *  https://intel.cantina.security/agents.md (all / early / npm / pypi / maven /
 *  exploited / malware) into /data/cantina/index.json via
 *  scripts/sync-cantina.mjs. Severity and status are upstream values; a GHSA
 *  that is only "maintainer-published" has not been reviewed by GitHub yet.
 *  No advisory prose is vendored — each row deep-links upstream.
 *
 *  Rendered both as its own CVE Intel tab and standalone (bare=false).
 */
import { useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { ExternalLink, Rss, ShieldAlert } from 'lucide-react';
import { DataPageLayout } from '../../components/DataPageLayout';
import { DataProvenance } from '../../components/DataProvenance';
import { Input } from '../../components/ui/Input';
import { AiSummaryCard } from '../../components/intel/AiSummaryCard';
import { PostAnalysisButton } from '../../components/threatintel/PostAnalysisButton';
import { useDataFetch } from '../../hooks/useDataFetch';
import { relativeAgo } from '../../lib/relativeTime';
import { sanitizeUrl } from '../../lib/sanitize-url';

interface CantinaItem {
  id: string;
  repository: string;
  severity: string;
  status: string;
  cves: string[];
  title: string;
  change: number | null;
  published: string | null;
  summary: string;
  url: string;
  category: string | null;
  feeds: string[];
  ecosystems: string[];
}

interface CantinaFeed {
  id: string;
  label: string;
  url: string;
  count: number;
  ok: boolean;
}

/** /data/cantina/index.json — mirrored by scripts/sync-cantina.mjs. */
interface CantinaIndex {
  generatedAt: string;
  upstream: { site: string; product: string; docs: string; attribution: string };
  feeds: CantinaFeed[];
  stats: {
    items: number;
    bySeverity: Record<string, number>;
    byStatus: Record<string, number>;
    byFeed: Record<string, number>;
    byEcosystem: Record<string, number>;
  };
  count: number;
  items: CantinaItem[];
}

const SEVERITY_TONE: Record<string, string> = {
  critical: 'border-severity-critical/40 text-severity-critical',
  high: 'border-severity-high/40 text-severity-high',
  medium: 'border-severity-medium/40 text-severity-medium',
  low: 'border-severity-low/40 text-severity-low',
};

const STATUS_LABEL: Record<string, string> = {
  'maintainer-published': 'maintainer-published',
  reviewed: 'GitHub-reviewed',
  exploited: 'KEV / exploited',
  malware: 'malicious package',
  withdrawn: 'withdrawn',
};

const STATUS_TONE: Record<string, string> = {
  exploited: 'border-severity-critical/40 text-severity-critical',
  malware: 'border-severity-critical/40 text-severity-critical',
  reviewed: 'border-emerald-500/40 text-emerald-600 dark:text-emerald-400',
  withdrawn: 'border-line-1 text-muted',
};

const SEVERITIES = ['critical', 'high', 'medium', 'low'];

export function Cantina({ bare = false }: { bare?: boolean }): JSX.Element {
  const { data, loading, error, refetch } = useDataFetch<CantinaIndex>({
    url: '/data/cantina/index.json',
    ttl: 10 * 60_000,
  });
  const [feed, setFeed] = useState('all');
  const [severity, setSeverity] = useState('all');
  const [status, setStatus] = useState('all');
  const [params] = useSearchParams();
  const [query, setQuery] = useState(params.get('q') ?? '');

  const statuses = useMemo(
    () =>
      Object.keys(data?.stats.byStatus ?? {}).sort(
        (a, b) => (data?.stats.byStatus[b] ?? 0) - (data?.stats.byStatus[a] ?? 0)
      ),
    [data]
  );

  const rows = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return (data?.items ?? []).filter((it) => {
      if (feed !== 'all' && !it.feeds.includes(feed)) return false;
      if (severity !== 'all' && it.severity !== severity) return false;
      if (status !== 'all' && it.status !== status) return false;
      if (needle && !`${it.id} ${it.repository} ${it.title} ${it.cves.join(' ')}`.toLowerCase().includes(needle))
        return false;
      return true;
    });
  }, [data, feed, severity, status, query]);

  const summaryItems = useMemo(
    () =>
      rows.slice(0, 20).map((it) => ({
        title: it.id,
        body: `${it.title} · ${it.severity ?? 'unknown'} · ${it.status}`,
        source: 'Cantina Intel',
      })),
    [rows]
  );

  const body = (
    <section className="surface-card rounded-card border border-line-1 p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="flex items-center gap-1.5 text-sm font-semibold text-heading">
          <ShieldAlert className="h-4 w-4 text-accent-text" />
          Cantina Intel — advisory early warning
          <span className="rounded-control border border-line-1 bg-surface-100 px-1.5 py-0.5 font-mono text-micro font-normal text-muted">
            up to 50 per feed
          </span>
        </h2>
        <div className="flex items-center gap-3 text-mini text-muted">
          <a
            href={sanitizeUrl(data?.upstream.docs ?? 'https://intel.cantina.security/agents.md')}
            target="_blank"
            rel="noopener noreferrer"
            className="hover:text-accent-text"
          >
            docs
          </a>
          <a
            href={sanitizeUrl(data?.upstream.product ?? 'https://www.cantina.security/vulnerability-intelligence')}
            target="_blank"
            rel="noopener noreferrer"
            className="hover:text-accent-text"
          >
            source: cantina.security <ExternalLink className="inline h-3 w-3" />
          </a>
        </div>
      </div>
      <p className="mt-1 text-mini text-muted">
        Advisories from the day the maintainers publish them, before GitHub review. Severity and status are upstream
        values — <strong>maintainer-published is not a GitHub-reviewed verdict</strong>. Every row links to the advisory
        upstream; no advisory text is copied here.
      </p>
      <DataProvenance
        className="mt-1.5"
        source="Cantina Intel"
        url={data?.upstream.product}
        generatedAt={data?.generatedAt}
        attribution={data?.upstream.attribution}
      />

      <div className="mt-2 flex flex-col gap-2 sm:flex-row sm:items-center">
        <div className="flex-1">
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search advisory, repository or CVE…"
            aria-label="Search Cantina advisories"
            className="py-1.5"
          />
        </div>
        <div className="flex flex-wrap gap-1">
          <FilterButton id="all" label="All feeds" active={feed === 'all'} onClick={() => setFeed('all')} />
          {(data?.feeds ?? []).map((f) => (
            <FilterButton
              key={f.id}
              id={f.id}
              label={`${f.label}${f.ok ? '' : ' (offline)'}`}
              active={feed === f.id}
              onClick={() => setFeed(f.id)}
              count={data?.stats.byFeed[f.id]}
            />
          ))}
        </div>
      </div>

      <div className="mt-2 flex flex-wrap gap-1" aria-label="Filter by severity">
        <FilterButton id="all" label="All severities" active={severity === 'all'} onClick={() => setSeverity('all')} />
        {SEVERITIES.map((s) => (
          <FilterButton
            key={s}
            id={s}
            label={s}
            active={severity === s}
            onClick={() => setSeverity(s)}
            count={data?.stats.bySeverity[s]}
          />
        ))}
      </div>
      <div className="mt-1 flex flex-wrap gap-1" aria-label="Filter by upstream status">
        <FilterButton id="all" label="All statuses" active={status === 'all'} onClick={() => setStatus('all')} />
        {statuses.map((s) => (
          <FilterButton
            key={s}
            id={s}
            label={STATUS_LABEL[s] ?? s}
            active={status === s}
            onClick={() => setStatus(s)}
            count={data?.stats.byStatus[s]}
          />
        ))}
      </div>

      <div aria-live="polite">
        {loading && !data && <p className="mt-2 text-mini font-mono text-muted">loading Cantina advisories…</p>}
        {error && !data && (
          <p className="mt-2 text-mini text-rose-600 dark:text-rose-400" role="alert">
            {error}
          </p>
        )}
        {data && rows.length === 0 && <p className="mt-2 text-mini text-muted">No advisories match these filters.</p>}
        {summaryItems.length > 0 && (
          <div className="mt-2">
            <AiSummaryCard
              surface="Cantina Intel"
              dayKey={data?.generatedAt?.slice(0, 10)}
              items={summaryItems}
              requireAdmin={false}
              autoFetch={false}
            />
          </div>
        )}
        {rows.length > 0 && (
          <ol className="mt-2 grid gap-1.5 sm:grid-cols-2">
            {rows.map((it) => (
              <li key={it.id} className="rounded-control border border-line-1 bg-surface-100 px-2 py-1.5">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span
                    className={`shrink-0 rounded-control border px-1 py-0.5 font-mono text-[9px] uppercase ${SEVERITY_TONE[it.severity] ?? 'border-line-1 text-muted'}`}
                    title="upstream severity"
                  >
                    {it.severity ?? 'unknown'}
                  </span>
                  <a
                    href={sanitizeUrl(it.url)}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="shrink-0 font-mono text-xs font-semibold text-accent-text hover:underline"
                    title="Read the advisory on Cantina Intel"
                  >
                    {it.id} <ExternalLink className="inline h-3 w-3" />
                  </a>
                  <span
                    className={`shrink-0 rounded-control border px-1 py-0.5 font-mono text-[9px] ${STATUS_TONE[it.status] ?? 'border-line-1 text-muted'}`}
                    title="upstream status"
                  >
                    {STATUS_LABEL[it.status] ?? it.status}
                  </span>
                  <span className="ml-auto font-mono text-micro text-muted">
                    {it.published ? relativeAgo(it.published) : ''}
                  </span>
                </div>
                <p className="mt-1 line-clamp-2 text-mini text-body" title={it.title}>
                  {it.repository || 'repository not named upstream'}
                </p>
                <div className="mt-1 flex flex-wrap items-center gap-1.5 text-micro text-muted">
                  {it.ecosystems.map((e) => (
                    <span key={e} className="rounded-control border border-line-1 px-1 py-0.5 font-mono">
                      {e}
                    </span>
                  ))}
                  {it.feeds.map((f) => (
                    <span key={f} className="font-mono opacity-70">
                      {f}
                    </span>
                  ))}
                  {it.cves.map((cve) => (
                    <Link
                      key={cve}
                      to={`/threatintel/cve/${encodeURIComponent(cve)}`}
                      className="font-mono text-accent-text hover:underline"
                    >
                      {cve}
                    </Link>
                  ))}
                  <span className="ml-auto">
                    <PostAnalysisButton
                      compact
                      title={it.id}
                      description={`${it.title} — ${it.severity ?? 'unknown'}, ${it.status}`}
                      source="Cantina Intel"
                    />
                  </span>
                </div>
              </li>
            ))}
          </ol>
        )}
        {data && (
          <p className="mt-2 flex flex-wrap items-center gap-2 text-micro text-muted">
            <Rss className="h-3 w-3" /> Snapshot {relativeAgo(data.generatedAt)} · {rows.length} of {data.count}{' '}
            advisories shown
            {data.feeds.some((f) => !f.ok) && (
              <span className="text-severity-high">· some upstream feeds were offline on this tick</span>
            )}
          </p>
        )}
      </div>
    </section>
  );

  return bare ? (
    body
  ) : (
    <DataPageLayout
      backTo="/threatintel/cves/cves"
      icon={<ShieldAlert size={28} />}
      title="Cantina Intel — Vulnerability Intelligence"
      description="Maintainer-published security advisories for open-source packages, before GitHub review. Mirrors seven public Cantina Atom feeds; every entry links to the advisory upstream."
      onRetry={refetch}
      loading={loading}
      error={error}
      maxWidthClass="max-w-6xl"
    >
      {body}
    </DataPageLayout>
  );
}

function FilterButton({
  id,
  label,
  active,
  onClick,
  count,
}: {
  id: string;
  label: string;
  active: boolean;
  onClick: () => void;
  count?: number;
}): JSX.Element {
  return (
    <button
      key={id}
      type="button"
      aria-pressed={active}
      onClick={onClick}
      className={`rounded-control border px-2 py-0.5 font-mono text-[10px] transition-colors ${
        active
          ? 'border-brand-500/60 bg-brand-500/10 text-brand-600 dark:text-brand-400'
          : 'border-line-1 text-muted hover:border-brand-500/30 hover:text-heading'
      }`}
    >
      {label}
      {count !== undefined ? ` (${count})` : ''}
    </button>
  );
}

export default Cantina;
