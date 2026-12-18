/** SecureFlow — public article-stream mirror.
 *
 *  https://secureflow.scope-sentry.top is a JS-only aggregator; its real public
 *  surface is /api/rss/all/articles, mirrored by scripts/sync-secureflow.mjs
 *  into /data/secureflow/index.json. We keep aggregation metadata and upstream
 *  links only. CVE ids come from titles (mentions, not verified advisories).
 *  Publication times are shown verbatim: upstream does not state a timezone.
 */
import { useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { ExternalLink, Radio } from 'lucide-react';
import { DataPageLayout } from '../../components/DataPageLayout';
import { DataProvenance } from '../../components/DataProvenance';
import { Input } from '../../components/ui/Input';
import { AiSummaryCard } from '../../components/intel/AiSummaryCard';
import { PostAnalysisButton } from '../../components/threatintel/PostAnalysisButton';
import { useDataFetch } from '../../hooks/useDataFetch';
import { relativeAgo } from '../../lib/relativeTime';
import { sanitizeUrl } from '../../lib/sanitize-url';

interface SecureFlowItem {
  id: string;
  title: string;
  link: string;
  source: string;
  category: string;
  published: string | null;
  cves: string[];
}
interface SecureFlowIndex {
  generatedAt: string;
  upstream: { site: string; all: string; blog: string; api: string; attribution: string };
  stats: {
    items: number;
    totalUpstream: number;
    withCves: number;
    byCategory: Record<string, number>;
    bySource: Record<string, number>;
  };
  count: number;
  items: SecureFlowItem[];
}

export function SecureFlow({ bare = false }: { bare?: boolean }): JSX.Element {
  const { data, loading, error, refetch } = useDataFetch<SecureFlowIndex>({
    url: '/data/secureflow/index.json',
    ttl: 600_000,
  });
  const [category, setCategory] = useState('all');
  const [source, setSource] = useState('all');
  const [params] = useSearchParams();
  const [query, setQuery] = useState(params.get('q') ?? '');

  const categories = useMemo(() => Object.keys(data?.stats.byCategory ?? {}).sort(), [data]);
  const sources = useMemo(
    () =>
      Object.entries(data?.stats.bySource ?? {})
        .sort((a, b) => b[1] - a[1])
        .map(([s]) => s),
    [data]
  );
  const rows = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return (data?.items ?? []).filter((i) => {
      if (category !== 'all' && i.category !== category) return false;
      if (source !== 'all' && i.source !== source) return false;
      if (needle && !`${i.title} ${i.source} ${i.cves.join(' ')}`.toLowerCase().includes(needle)) return false;
      return true;
    });
  }, [data, category, source, query]);

  const summaryItems = useMemo(
    () =>
      rows.slice(0, 20).map((i) => ({
        title: i.title,
        body: `${i.source} · ${i.category} · ${i.published ?? ''}`,
        source: 'SecureFlow',
      })),
    [rows]
  );

  const body = (
    <section className="surface-card rounded-card border border-line-1 p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="flex items-center gap-1.5 text-sm font-semibold text-heading">
          <Radio className="h-4 w-4 text-accent-text" />
          SecureFlow — aggregated security stream
          <span className="rounded-control border border-line-1 bg-surface-100 px-1.5 py-0.5 font-mono text-micro font-normal text-muted">
            top {data?.count ?? 300}
          </span>
        </h2>
        <div className="flex items-center gap-3 text-mini text-muted">
          <a
            href={sanitizeUrl(data?.upstream.all ?? 'https://secureflow.scope-sentry.top/all')}
            target="_blank"
            rel="noopener noreferrer"
            className="hover:text-accent-text"
          >
            /all
          </a>
          <a
            href={sanitizeUrl(data?.upstream.blog ?? 'https://secureflow.scope-sentry.top/blog')}
            target="_blank"
            rel="noopener noreferrer"
            className="hover:text-accent-text"
          >
            /blog <ExternalLink className="inline h-3 w-3" />
          </a>
        </div>
      </div>
      <p className="mt-1 text-mini text-muted">
        Titles, sources and links from SecureFlow's public JSON API — Chinese security communities, bug-bounty
        disclosures, ZDI advisories and more. CVE ids are extracted from titles:{' '}
        <strong>mentions, not verified advisories</strong>. Publication times are shown as upstream publishes them (no
        timezone stated).
      </p>
      <DataProvenance
        className="mt-1.5"
        source="SecureFlow"
        url={data?.upstream.all}
        generatedAt={data?.generatedAt}
        attribution={data?.upstream.attribution}
      />
      <div className="mt-2 flex flex-col gap-2 sm:flex-row sm:items-center">
        <div className="flex-1">
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search title, source or CVE…"
            aria-label="Search SecureFlow articles"
            className="py-1.5"
          />
        </div>
        <select
          value={source}
          onChange={(e) => setSource(e.target.value)}
          aria-label="Filter by source"
          className="rounded-control border border-line-input bg-input-200 px-2 py-1.5 font-mono text-xs text-heading"
        >
          <option value="all">All sources</option>
          {sources.map((s) => (
            <option key={s} value={s}>
              {s} ({data?.stats.bySource[s]})
            </option>
          ))}
        </select>
      </div>
      <div className="mt-1 flex flex-wrap gap-1" aria-label="Filter by category">
        <button
          type="button"
          aria-pressed={category === 'all'}
          onClick={() => setCategory('all')}
          className={`rounded-control border px-2 py-0.5 font-mono text-[10px] ${category === 'all' ? 'border-brand-500/60 bg-brand-500/10 text-brand-600 dark:text-brand-400' : 'border-line-1 text-muted hover:text-heading'}`}
        >
          All categories
        </button>
        {categories.map((c) => (
          <button
            key={c}
            type="button"
            aria-pressed={category === c}
            onClick={() => setCategory(c)}
            className={`rounded-control border px-2 py-0.5 font-mono text-[10px] ${category === c ? 'border-brand-500/60 bg-brand-500/10 text-brand-600 dark:text-brand-400' : 'border-line-1 text-muted hover:text-heading'}`}
          >
            {c} ({data?.stats.byCategory[c]})
          </button>
        ))}
      </div>
      <div aria-live="polite">
        {loading && !data && <p className="mt-2 text-mini font-mono text-muted">loading SecureFlow articles…</p>}
        {error && !data && (
          <p className="mt-2 text-mini text-rose-600 dark:text-rose-400" role="alert">
            {error}
          </p>
        )}
        {data && rows.length === 0 && <p className="mt-2 text-mini text-muted">No articles match these filters.</p>}
        {summaryItems.length > 0 && (
          <div className="mt-2">
            <AiSummaryCard
              surface="SecureFlow"
              dayKey={data?.generatedAt?.slice(0, 10)}
              items={summaryItems}
              requireAdmin={false}
              autoFetch={false}
            />
          </div>
        )}
        {rows.length > 0 && (
          <ol className="mt-2 grid gap-1.5 sm:grid-cols-2">
            {rows.map((i) => (
              <li key={i.id} className="rounded-control border border-line-1 bg-surface-100 px-2 py-1.5">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="rounded-control border border-line-1 px-1 py-0.5 font-mono text-[9px] text-muted">
                    {i.category || 'other'}
                  </span>
                  <a
                    href={sanitizeUrl(i.link)}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-xs font-semibold text-heading hover:text-accent-text"
                  >
                    {i.title} <ExternalLink className="inline h-3 w-3" />
                  </a>
                </div>
                <div className="mt-1 flex flex-wrap items-center gap-1.5 font-mono text-micro text-muted">
                  <span>{i.source}</span>
                  <span>· {i.published ?? 'undated'}</span>
                  {i.cves.map((cve) => (
                    <Link
                      key={cve}
                      to={`/threatintel/cve/${encodeURIComponent(cve)}`}
                      className="text-accent-text hover:underline"
                    >
                      {cve}
                    </Link>
                  ))}
                  <span className="ml-auto">
                    <PostAnalysisButton
                      compact
                      title={i.title}
                      description={`${i.source} · ${i.category} · ${i.published ?? ''}`}
                      source="SecureFlow"
                    />
                  </span>
                </div>
              </li>
            ))}
          </ol>
        )}
        {data && (
          <p className="mt-2 text-micro text-muted">
            Snapshot {relativeAgo(data.generatedAt)} · {rows.length} of {data.count} shown · {data.stats.withCves} title
            mentions of a CVE · {data.stats.totalUpstream.toLocaleString()} articles upstream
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
      icon={<Radio size={28} />}
      title="SecureFlow — aggregated security stream"
      description="Public article stream from secureflow.scope-sentry.top: Chinese security communities, bug-bounty reports and advisory blogs. Metadata and upstream links only."
      onRetry={refetch}
      loading={loading}
      error={error}
      maxWidthClass="max-w-6xl"
    >
      {body}
    </DataPageLayout>
  );
}

export default SecureFlow;
