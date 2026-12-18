/** tic.sg Threat Intelligence Centre — TLP:CLEAR advisory mirror.
 *
 *  Reads /data/ticsg/index.json, built by scripts/sync-ticsg.mjs from the
 *  public /api/v1/catalog.json and /rss.xml. Only metadata is mirrored:
 *  tier, CVSS / EPSS / KEV, track, platforms and upstream links. Detection
 *  packs, rules and the IOC CSV are deliberately NOT vendored. Tier / KEV are
 *  upstream assessments, not our verdicts.
 */
import { useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { ExternalLink, Rss, ShieldCheck } from 'lucide-react';
import { DataPageLayout } from '../../components/DataPageLayout';
import { DataProvenance } from '../../components/DataProvenance';
import { Input } from '../../components/ui/Input';
import { AiSummaryCard } from '../../components/intel/AiSummaryCard';
import { PostAnalysisButton } from '../../components/threatintel/PostAnalysisButton';
import { useDataFetch } from '../../hooks/useDataFetch';
import { relativeAgo } from '../../lib/relativeTime';
import { sanitizeUrl } from '../../lib/sanitize-url';

interface TicsgCve {
  cve: string;
  tier: string;
  kev: boolean;
  epss: number | null;
  cvss: number | null;
  severity: string;
}
interface TicsgAdvisory {
  slug: string;
  title: string;
  summary: string;
  type: string;
  tier: string;
  domain: string;
  version: string;
  published: string | null;
  evaluatedDate: string | null;
  cveIds: string[];
  hasKev: boolean;
  maxCvss: number | null;
  maxEpss: number | null;
  platforms: string[];
  techniques: string[];
  validation: string;
  url: string;
  cves: TicsgCve[];
  rss: { description: string; published: string | null; url: string } | null;
}
interface TicsgIndex {
  generatedAt: string;
  upstream: { site: string; catalog: string; feed: string; attribution: string };
  stats: {
    advisories: number;
    rssItems: number;
    kev: number;
    byTier: Record<string, number>;
    byDomain: Record<string, number>;
    byPlatform: Record<string, number>;
  };
  count: number;
  items: TicsgAdvisory[];
}

const TIER_TONE: Record<string, string> = {
  Critical: 'border-severity-critical/40 text-severity-critical',
  High: 'border-severity-high/40 text-severity-high',
  Campaign: 'border-severity-info/40 text-severity-info',
  Medium: 'border-severity-medium/40 text-severity-medium',
};

type TierFilter = 'all' | 'Critical' | 'High' | 'Campaign' | 'Medium';
type Sort = 'newest' | 'cvss';

export function Ticsg({ bare = false }: { bare?: boolean }): JSX.Element {
  const { data, loading, error, refetch } = useDataFetch<TicsgIndex>({ url: '/data/ticsg/index.json', ttl: 600_000 });
  const [tier, setTier] = useState<TierFilter>('all');
  const [domain, setDomain] = useState('all');
  const [kevOnly, setKevOnly] = useState(false);
  const [sort, setSort] = useState<Sort>('newest');
  const [params] = useSearchParams();
  const [query, setQuery] = useState(params.get('q') ?? '');

  const domains = useMemo(() => Object.keys(data?.stats.byDomain ?? {}).sort(), [data]);
  const rows = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return (data?.items ?? [])
      .filter((a) => {
        if (tier !== 'all' && a.tier !== tier) return false;
        if (domain !== 'all' && a.domain !== domain) return false;
        if (kevOnly && !a.hasKev) return false;
        if (needle && !`${a.title} ${a.summary} ${a.cveIds.join(' ')}`.toLowerCase().includes(needle)) return false;
        return true;
      })
      .sort((a, b) =>
        sort === 'cvss'
          ? (b.maxCvss ?? 0) - (a.maxCvss ?? 0)
          : String(b.published ?? '').localeCompare(String(a.published ?? ''))
      );
  }, [data, tier, domain, kevOnly, sort, query]);

  const summaryItems = useMemo(
    () =>
      rows.slice(0, 20).map((a) => ({
        title: a.cveIds[0] ?? a.slug,
        body: `${a.summary} · ${a.tier ?? 'ungraded'} · ${a.domain ?? ''}`,
        source: 'tic.sg',
      })),
    [rows]
  );

  const chips = (
    <div className="mt-2 flex flex-wrap gap-1" aria-label="Filter advisories">
      {(['all', 'Critical', 'High', 'Campaign', 'Medium'] as const).map((t) => (
        <button
          key={t}
          type="button"
          aria-pressed={tier === t}
          onClick={() => setTier(t)}
          className={`rounded-control border px-2 py-0.5 font-mono text-[10px] transition-colors ${
            tier === t
              ? 'border-brand-500/60 bg-brand-500/10 text-brand-600 dark:text-brand-400'
              : 'border-line-1 text-muted hover:text-heading'
          }`}
        >
          {t === 'all' ? 'All tiers' : `${t} (${data?.stats.byTier[t] ?? 0})`}
        </button>
      ))}
      <span className="mx-1 w-px bg-line-1" aria-hidden="true" />
      {domains.map((d) => (
        <button
          key={d}
          type="button"
          aria-pressed={domain === d}
          onClick={() => setDomain(d)}
          className={`rounded-control border px-2 py-0.5 font-mono text-[10px] transition-colors ${
            domain === d
              ? 'border-brand-500/60 bg-brand-500/10 text-brand-600 dark:text-brand-400'
              : 'border-line-1 text-muted hover:text-heading'
          }`}
        >
          {d}
        </button>
      ))}
      <button
        type="button"
        aria-pressed={kevOnly}
        onClick={() => setKevOnly((v) => !v)}
        className={`rounded-control border px-2 py-0.5 font-mono text-[10px] transition-colors ${
          kevOnly
            ? 'border-severity-critical/50 bg-severity-critical/10 text-severity-critical'
            : 'border-line-1 text-muted hover:text-heading'
        }`}
      >
        KEV only ({data?.stats.kev ?? 0})
      </button>
      <select
        value={sort}
        onChange={(e) => setSort(e.target.value as Sort)}
        aria-label="Sort advisories"
        className="ml-auto rounded-control border border-line-input bg-input-200 px-2 py-0.5 font-mono text-[10px] text-heading"
      >
        <option value="newest">Newest</option>
        <option value="cvss">Highest CVSS</option>
      </select>
    </div>
  );

  const body = (
    <section className="surface-card rounded-card border border-line-1 p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="flex items-center gap-1.5 text-sm font-semibold text-heading">
          <ShieldCheck className="h-4 w-4 text-accent-text" />
          tic.sg — TLP:CLEAR advisories
          <span className="rounded-control border border-line-1 bg-surface-100 px-1.5 py-0.5 font-mono text-micro font-normal text-muted">
            TLP:CLEAR
          </span>
        </h2>
        <a
          href={sanitizeUrl(data?.upstream.site ?? 'https://tic.sg/')}
          target="_blank"
          rel="noopener noreferrer"
          className="text-mini text-muted hover:text-accent-text"
        >
          source: tic.sg <ExternalLink className="inline h-3 w-3" />
        </a>
      </div>
      <p className="mt-1 text-mini text-muted">
        Verified advisories with multi-SIEM detection coverage. Tier, CVSS and KEV flags are tic.sg's own assessments;
        exposure is an architectural estimate, not local topology. Rules, detection packs and IOCs stay upstream.
      </p>
      <DataProvenance
        className="mt-1.5"
        source="tic.sg"
        url={data?.upstream.site}
        generatedAt={data?.generatedAt}
        attribution={data?.upstream.attribution}
        tlp="TLP:CLEAR"
      />
      <div className="mt-2 max-w-sm">
        <Input
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search advisory or CVE…"
          aria-label="Search tic.sg advisories"
          className="py-1.5"
        />
      </div>
      {chips}
      <div aria-live="polite">
        {loading && !data && <p className="mt-2 text-mini font-mono text-muted">loading tic.sg advisories…</p>}
        {error && !data && (
          <p className="mt-2 text-mini text-rose-600 dark:text-rose-400" role="alert">
            {error}
          </p>
        )}
        {data && rows.length === 0 && <p className="mt-2 text-mini text-muted">No advisories match these filters.</p>}
        {summaryItems.length > 0 && (
          <div className="mt-2">
            <AiSummaryCard
              surface="tic.sg Advisories"
              dayKey={data?.generatedAt?.slice(0, 10)}
              items={summaryItems}
              requireAdmin={false}
              autoFetch={false}
            />
          </div>
        )}
        {rows.length > 0 && (
          <ol className="mt-2 grid gap-1.5">
            {rows.map((a) => (
              <li key={a.slug} className="rounded-control border border-line-1 bg-surface-100 px-3 py-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span
                    className={`rounded-control border px-1.5 py-0.5 font-mono text-[9px] font-bold uppercase ${TIER_TONE[a.tier] ?? 'border-line-1 text-muted'}`}
                  >
                    {a.tier || 'ungraded'}
                  </span>
                  {a.hasKev && (
                    <span className="rounded-control border border-severity-critical/40 px-1.5 py-0.5 font-mono text-[9px] text-severity-critical">
                      CISA KEV
                    </span>
                  )}
                  <a
                    href={sanitizeUrl(a.url)}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-xs font-semibold text-heading hover:text-accent-text"
                  >
                    {a.title} <ExternalLink className="inline h-3 w-3" />
                  </a>
                  <span className="ml-auto font-mono text-micro text-muted">
                    {a.published ? relativeAgo(a.published) : ''}
                  </span>
                </div>
                <p className="mt-1 line-clamp-2 text-mini text-body">{a.summary}</p>
                <div className="mt-1 flex flex-wrap items-center gap-1.5 font-mono text-micro text-muted">
                  {a.maxCvss !== null && <span title="upstream CVSS">CVSS {a.maxCvss}</span>}
                  {a.maxEpss !== null && a.maxEpss > 0 && (
                    <span title="upstream EPSS">EPSS {(a.maxEpss * 100).toFixed(2)}%</span>
                  )}
                  {a.domain && <span>· {a.domain}</span>}
                  {a.platforms.map((p) => (
                    <span key={p} className="rounded-control border border-line-1 px-1 py-0.5">
                      {p}
                    </span>
                  ))}
                  {a.techniques.map((t) => (
                    <span key={t} className="rounded-control border border-line-1 px-1 py-0.5">
                      {t}
                    </span>
                  ))}
                  {a.cveIds.map((cve) => (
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
                      title={a.cveIds[0] ?? a.slug}
                      description={`${a.title} — ${a.summary}`}
                      source="tic.sg"
                    />
                  </span>
                </div>
              </li>
            ))}
          </ol>
        )}
        {data && (
          <p className="mt-2 flex items-center gap-2 text-micro text-muted">
            <Rss className="h-3 w-3" /> Snapshot {relativeAgo(data.generatedAt)} · {rows.length} of {data.count}{' '}
            advisories · {data.stats.kev} KEV · {data.stats.rssItems} in RSS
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
      icon={<ShieldCheck size={28} />}
      title="tic.sg — Threat Intelligence Centre"
      description="TLP:CLEAR verified advisories and multi-SIEM detection coverage from tic.sg. Metadata mirror only — detection packs, rules and IOCs stay upstream."
      onRetry={refetch}
      loading={loading}
      error={error}
      maxWidthClass="max-w-6xl"
    >
      {body}
    </DataPageLayout>
  );
}

export default Ticsg;
