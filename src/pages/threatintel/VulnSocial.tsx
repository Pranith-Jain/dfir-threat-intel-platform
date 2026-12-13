/**
 * VulnSocial tab — a working replica of vulnsocial.com's public information
 * architecture, built from factual metadata mirrored out of the site's
 * server-rendered pages. No upstream code, CSS, images or article bodies are
 * vendored; every record deep-links to its canonical upstream page.
 */
import { useMemo, useState, type JSX } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  ArrowUpRight,
  BookOpen,
  Building2,
  Clock3,
  ExternalLink,
  Factory,
  ListFilter,
  Search,
  ShieldAlert,
  Wrench,
} from 'lucide-react';
import { PageMeta } from '../../components/PageMeta';
import { AiSummaryCard } from '../../components/intel/AiSummaryCard';
import { PostAnalysisButton } from '../../components/threatintel/PostAnalysisButton';
import { useDataFetch } from '../../hooks/useDataFetch';
import { sanitizeUrl } from '../../lib/sanitize-url';
import { relativeAgo } from '../../lib/relativeTime';

type TabId = 'radar' | 'poc' | 'exploited' | 'briefs' | 'vendors' | 'industries' | 'catalog';
type Signal = 'all' | 'kev' | 'exploited' | 'poc' | 'patched' | 'unpatched';
type Sort = 'priority' | 'mentions' | 'cvss' | 'recent';

interface VsRow {
  id: string;
  url: string;
  mirrored: boolean;
  urgency: string | null;
  sla: string | null;
  cvssScore: number | null;
  cvssSeverity: string | null;
  cvssSource: string | null;
  cvssVersion: string | null;
  kev: boolean;
  kevName: string | null;
  kevDueDate: string | null;
  exploitation: boolean;
  weaponized: boolean;
  poc: boolean;
  patch: boolean;
  mentions: number;
  days: number;
  percentile: number | null;
  classification: string | null;
  description: string | null;
  vendors?: string[];
  lastSeen: string | null;
  hubs: string[];
  brief: string | null;
  directive: string;
}

interface VsIndex {
  generatedAt: string;
  source: string;
  sourceUrl: string;
  note: string;
  counts: {
    cves: number;
    bodies: number;
    withPlainEnglish: number;
    catalog: number;
    briefs: number;
    vendors: number;
    industries: number;
  };
  hubs: Record<string, { label: string; path: string; count: number }>;
  cves: VsRow[];
}

interface BriefRow {
  slug: string;
  title: string;
  description?: string;
  cveId?: string;
  cveIds?: string[];
  tags?: string[];
  readingMinutes?: number;
  publishedHint?: string;
}

interface VendorRow {
  vendor: string;
  displayName?: string;
  iconUrl?: string;
  cve_count?: number;
  mention_count?: number;
}

interface IndustryRow {
  industry: string;
  slug: string;
  /** Upstream publishes a COUNT here, not an array of CVE ids. */
  trending_cves_30d?: number | string[] | null;
}

interface Directory<T> {
  count: number;
  rows: T[];
  sourceUrl: string;
}

interface Catalog {
  count: number;
  cves: Array<{ id: string; lastmod: string | null }>;
}

const TABS: Array<{ id: TabId; label: string }> = [
  { id: 'radar', label: 'Radar' },
  { id: 'poc', label: 'PoC' },
  { id: 'exploited', label: 'Exploited' },
  { id: 'briefs', label: 'Briefs' },
  { id: 'vendors', label: 'Vendors' },
  { id: 'industries', label: 'Industries' },
  { id: 'catalog', label: 'Catalog' },
];

const SIGNALS: Array<{ id: Signal; label: string }> = [
  { id: 'all', label: 'All' },
  { id: 'kev', label: 'CISA KEV' },
  { id: 'exploited', label: 'Active' },
  { id: 'poc', label: 'PoC / Tooling' },
  { id: 'patched', label: 'Patched' },
  { id: 'unpatched', label: 'Unpatched' },
];

const CHIP_BASE = 'rounded border px-1.5 py-0.5 font-mono text-micro';

function Chip({
  children,
  tone = 'neutral',
  title,
}: {
  children: React.ReactNode;
  tone?: 'neutral' | 'critical' | 'active' | 'poc' | 'good';
  title?: string;
}) {
  const cls = {
    neutral: 'border-line-1 text-muted',
    critical: 'border-rose-500/40 bg-rose-500/10 text-rose-700 dark:text-rose-300',
    active: 'border-orange-500/40 bg-orange-500/10 text-orange-700 dark:text-orange-300',
    poc: 'border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300',
    good: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
  }[tone];
  return (
    <span className={`${CHIP_BASE} ${cls}`} title={title}>
      {children}
    </span>
  );
}

function External({ href, children, className = '' }: { href: string; children: React.ReactNode; className?: string }) {
  const safe = sanitizeUrl(href);
  if (!safe) return <span className={className}>{children}</span>;
  return (
    <a
      href={safe}
      target="_blank"
      rel="noopener noreferrer"
      className={`inline-flex items-center gap-1 text-sky-600 hover:underline dark:text-sky-400 ${className}`}
    >
      {children} <ExternalLink size={10} />
    </a>
  );
}

function PillButton({
  active,
  onClick,
  children,
  title,
}: {
  active: boolean;
  onClick: () => void;
  children: React.ReactNode;
  title?: string;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      title={title}
      aria-pressed={active}
      className={`rounded-full border px-2.5 py-1 text-mini transition-colors ${active ? 'border-rose-500/50 bg-rose-500/10 text-rose-700 dark:text-rose-300' : 'border-line-1 text-muted hover:text-heading'}`}
    >
      {children}
    </button>
  );
}

function CveCard({ row, expanded, onToggle }: { row: VsRow; expanded: boolean; onToggle: () => void }) {
  return (
    <article className="surface-card p-3">
      <div className="flex flex-wrap items-center gap-1.5">
        <Link
          to={`/threatintel/cve/${encodeURIComponent(row.id)}`}
          className="font-mono text-sm font-semibold text-heading hover:underline"
        >
          {row.id}
        </Link>
        <Chip tone="critical">{row.urgency ?? 'unrated'}</Chip>
        {row.kev && (
          <Chip tone="critical" title={row.kevDueDate ? `KEV due ${row.kevDueDate}` : 'CISA KEV'}>
            KEV
          </Chip>
        )}
        {row.exploitation && <Chip tone="active">active</Chip>}
        {row.weaponized && <Chip tone="active">weaponized</Chip>}
        {row.poc && <Chip tone="poc">PoC</Chip>}
        {row.patch ? <Chip tone="good">patched</Chip> : <Chip tone="poc">unpatched</Chip>}
        {!row.mirrored && <Chip title="Upstream row only — decision body not mirrored yet">upstream only</Chip>}
      </div>

      <p className="mt-2 line-clamp-2 text-mini leading-relaxed text-body">{row.description || row.directive}</p>

      {expanded && (
        <div className="mt-3 space-y-2 rounded-lg border border-line-1 bg-surface-100/60 p-2.5">
          <p className="text-mini leading-relaxed text-body">{row.directive}</p>
          {row.kevName && <p className="text-micro text-muted">KEV: {row.kevName}</p>}
          {(row.vendors ?? []).length > 0 && (
            <p className="text-micro text-muted">Vendors: {row.vendors!.join(', ')}</p>
          )}
          <div className="flex flex-wrap gap-1">
            {row.hubs.map((h) => (
              <span key={h} className="rounded border border-line-1 px-1.5 py-0.5 font-mono text-micro text-muted">
                {h}
              </span>
            ))}
          </div>
        </div>
      )}

      <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-micro text-muted">
        <span className="inline-flex items-center gap-1">
          <ShieldAlert size={10} /> CVSS {row.cvssScore ?? 'n/a'} {row.cvssSeverity ?? ''}{' '}
          {row.cvssSource ? `· ${row.cvssSource}` : ''}
        </span>
        <span className="inline-flex items-center gap-1">
          <Clock3 size={10} /> SLA {row.sla ?? 'n/a'}
        </span>
        <span className="inline-flex items-center gap-1">
          <Activity size={10} /> {row.mentions.toLocaleString()} mentions
        </span>
        {row.percentile != null && <span>p{row.percentile.toFixed(0)}</span>}
        {row.brief && <span className="text-violet-600 dark:text-violet-300">brief</span>}
        <PostAnalysisButton compact title={row.id} description={row.description || row.directive} source="VulnSocial" />
        <button
          type="button"
          onClick={onToggle}
          aria-expanded={expanded}
          className="ml-auto text-sky-600 hover:underline dark:text-sky-400"
        >
          {expanded ? 'less' : 'triage'}
        </button>
        <External href={row.url}>upstream</External>
        <Link
          to={`/threatintel/cve/${encodeURIComponent(row.id)}`}
          className="inline-flex items-center gap-1 text-sky-600 hover:underline dark:text-sky-400"
        >
          decision <ArrowUpRight size={9} />
        </Link>
      </div>
    </article>
  );
}

export default function VulnSocial({ bare = false }: { bare?: boolean }): JSX.Element {
  const [active, setActive] = useState<TabId>('radar');
  const [q, setQ] = useState('');
  const [signal, setSignal] = useState<Signal>('all');
  const [sort, setSort] = useState<Sort>('priority');
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [catalogQ, setCatalogQ] = useState('');
  const [catalogPage, setCatalogPage] = useState(0);
  const isCveTab = active === 'radar' || active === 'poc' || active === 'exploited';

  const { data, loading, error } = useDataFetch<VsIndex>({ url: '/data/vulnsocial/index.json', ttl: 10 * 60_000 });
  const briefs = useDataFetch<Directory<BriefRow>>({
    url: active === 'briefs' ? '/data/vulnsocial/briefs.json' : null,
    ttl: 60 * 60_000,
  });
  const vendors = useDataFetch<Directory<VendorRow>>({
    url: active === 'vendors' ? '/data/vulnsocial/vendors.json' : null,
    ttl: 60 * 60_000,
  });
  const industries = useDataFetch<Directory<IndustryRow>>({
    url: active === 'industries' ? '/data/vulnsocial/industries.json' : null,
    ttl: 60 * 60_000,
  });
  const catalog = useDataFetch<Catalog>({
    url: active === 'catalog' ? '/data/vulnsocial/catalog.json' : null,
    ttl: 60 * 60_000,
  });
  const sourceUrl = data?.sourceUrl ?? 'https://vulnsocial.com';

  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    const list = (data?.cves ?? []).filter((c) => {
      if (!c.hubs.includes(active)) return false;
      if (signal === 'kev' && !c.kev) return false;
      if (signal === 'exploited' && !c.exploitation) return false;
      if (signal === 'poc' && !c.poc) return false;
      if (signal === 'patched' && !c.patch) return false;
      if (signal === 'unpatched' && c.patch) return false;
      if (
        needle &&
        !`${c.id} ${c.description ?? ''} ${c.directive} ${(c.vendors ?? []).join(' ')}`.toLowerCase().includes(needle)
      )
        return false;
      return true;
    });
    const by: Record<Sort, (a: VsRow, b: VsRow) => number> = {
      priority: (a, b) => (b.percentile ?? 0) - (a.percentile ?? 0) || b.mentions - a.mentions,
      mentions: (a, b) => b.mentions - a.mentions,
      cvss: (a, b) => (b.cvssScore ?? 0) - (a.cvssScore ?? 0),
      recent: (a, b) => String(b.lastSeen ?? '').localeCompare(String(a.lastSeen ?? '')),
    };
    return [...list].sort(by[sort]);
  }, [data?.cves, active, signal, sort, q]);

  const catalogRows = useMemo(() => {
    const needle = catalogQ.trim().toUpperCase();
    return (catalog.data?.cves ?? []).filter((c) => !needle || c.id.includes(needle));
  }, [catalog.data?.cves, catalogQ]);
  const catalogSlice = catalogRows.slice(catalogPage * 100, catalogPage * 100 + 100);
  const mirrored = useMemo(() => new Set((data?.cves ?? []).filter((c) => c.mirrored).map((c) => c.id)), [data?.cves]);

  const toggle = (id: string) =>
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  const body = (
    <div className="space-y-4">
      <PageMeta
        title="VulnSocial — upstream CVE decision radar"
        description="Public triage decisions, radar hubs, briefs, vendor and industry directories, and the full CVE catalog mirrored from VulnSocial with attribution."
        section="Threat Intel"
        canonicalPath="/threatintel/cves/cves?tab=vulnsocial"
      />

      {data && (
        <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-mini text-muted">
          <span>
            <span className="font-mono font-semibold text-fg">{data.counts.cves}</span> tracked CVEs
          </span>
          <span>
            <span className="font-mono font-semibold text-fg">{data.counts.bodies}</span> decision bodies
          </span>
          <span>
            <span className="font-mono font-semibold text-fg">
              {Object.values(data.hubs).reduce((n, h) => n + h.count, 0)}
            </span>{' '}
            radar rows
          </span>
          <span>
            <span className="font-mono font-semibold text-fg">{data.counts.catalog.toLocaleString()}</span> catalog ids
          </span>
          <span>mirrored {relativeAgo(data.generatedAt)}</span>
          <External href={sourceUrl}>vulnsocial.com</External>
        </div>
      )}

      <div className="flex flex-wrap items-center gap-1.5" role="tablist" aria-label="VulnSocial surfaces">
        {TABS.map((t) => (
          <PillButton
            key={t.id}
            active={active === t.id}
            onClick={() => {
              setActive(t.id);
              setCatalogPage(0);
            }}
          >
            {t.label}
            {t.id === 'catalog' && data ? ` (${data.counts.catalog.toLocaleString()})` : ''}
          </PillButton>
        ))}
      </div>

      {isCveTab && (
        <>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative min-w-[220px] flex-1">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" />
              <input
                value={q}
                onChange={(e) => setQ(e.target.value)}
                placeholder="Search CVE, vendor or directive…"
                aria-label="Search CVE decisions"
                className="w-full rounded-lg border border-line-1 bg-surface-100 py-1.5 pl-8 pr-3 text-mini text-fg placeholder:text-muted focus:border-sky-500 focus:outline-none"
              />
            </div>
            <div className="flex items-center gap-1">
              <ListFilter size={12} className="text-muted" />
              {SIGNALS.map((s) => (
                <PillButton key={s.id} active={signal === s.id} onClick={() => setSignal(s.id)}>
                  {s.label}
                </PillButton>
              ))}
            </div>
            <select
              value={sort}
              onChange={(e) => setSort(e.target.value as Sort)}
              aria-label="Sort decisions"
              className="rounded-lg border border-line-1 bg-surface-100 px-2 py-1.5 text-mini text-fg"
            >
              <option value="priority">Priority</option>
              <option value="mentions">Mentions</option>
              <option value="cvss">CVSS</option>
              <option value="recent">Recently seen</option>
            </select>
          </div>
          <p className="text-mini text-muted">
            {rows.length} of {data?.hubs?.[active]?.count ?? 0} in the {active} hub · {data?.counts.cves ?? 0} decision
            bodies mirrored
          </p>
          {rows.length > 0 && (
            <AiSummaryCard
              surface="VulnSocial Radar"
              dayKey={data?.generatedAt?.slice(0, 10)}
              requireAdmin={false}
              autoFetch={false}
              items={rows.slice(0, 20).map((c) => ({
                title: c.id,
                body: c.description || c.directive,
                source: 'VulnSocial',
              }))}
            />
          )}
        </>
      )}

      {loading && !data && <p className="text-mini font-mono text-muted">loading decision radar…</p>}
      {error && !data && <p className="text-mini text-rose-600 dark:text-rose-400">{error}</p>}

      {isCveTab && (
        <div className="grid gap-2 lg:grid-cols-2">
          {rows.map((c) => (
            <CveCard key={c.id} row={c} expanded={expanded.has(c.id)} onToggle={() => toggle(c.id)} />
          ))}
        </div>
      )}
      {isCveTab && data && rows.length === 0 && (
        <p className="surface-card p-6 text-center text-mini text-muted">No decisions match that filter.</p>
      )}

      {active === 'briefs' && (
        <div className="grid gap-2 lg:grid-cols-2">
          {(briefs.data?.rows ?? []).map((p) => {
            const href = `${sourceUrl}/blog/${p.slug}`;
            return (
              <article key={p.slug} className="surface-card p-3">
                <div className="flex flex-wrap items-center gap-1.5">
                  <BookOpen size={12} className="text-violet-600 dark:text-violet-300" />
                  <External href={href} className="font-semibold text-heading">
                    {p.title}
                  </External>
                </div>
                {p.description && (
                  <p className="mt-2 line-clamp-2 text-mini leading-relaxed text-body">{p.description}</p>
                )}
                <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-micro text-muted">
                  {p.publishedHint && <span>{p.publishedHint}</span>}
                  {p.readingMinutes != null && (
                    <span className="inline-flex items-center gap-1">
                      <Clock3 size={10} /> {p.readingMinutes} min
                    </span>
                  )}
                  {(p.tags ?? []).slice(0, 5).map((tag) => (
                    <span key={tag} className="rounded border border-line-1 px-1.5 py-0.5">
                      {tag}
                    </span>
                  ))}
                  {p.cveId && (
                    <Link
                      to={`/threatintel/cve/${encodeURIComponent(p.cveId)}`}
                      className="font-mono text-sky-600 hover:underline dark:text-sky-400"
                    >
                      {p.cveId}
                    </Link>
                  )}
                  <PostAnalysisButton
                    compact
                    title={p.title}
                    description={p.description ?? ''}
                    source="VulnSocial briefs"
                  />
                </div>
              </article>
            );
          })}
          {briefs.data && (briefs.data.rows ?? []).length === 0 && (
            <p className="surface-card p-6 text-center text-mini text-muted">No briefs mirrored.</p>
          )}
          {!briefs.data && <p className="text-mini font-mono text-muted">loading briefs…</p>}
        </div>
      )}

      {active === 'vendors' && (
        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
          {(vendors.data?.rows ?? []).map((v) => (
            <article key={v.vendor} className="surface-card flex items-center gap-3 p-3">
              {v.iconUrl && sanitizeUrl(v.iconUrl) && (
                <img
                  src={sanitizeUrl(v.iconUrl) ?? undefined}
                  alt=""
                  width={24}
                  height={24}
                  className="h-6 w-6 shrink-0 rounded"
                  loading="lazy"
                />
              )}
              <Building2 size={18} className="shrink-0 text-muted" />
              <div className="min-w-0 flex-1">
                <External href={`${sourceUrl}/vendors/${v.vendor}`} className="font-semibold text-heading">
                  {v.displayName || v.vendor}
                </External>
                <p className="text-micro text-muted">
                  {v.cve_count ?? 0} CVEs · {(v.mention_count ?? 0).toLocaleString()} mentions
                </p>
              </div>
            </article>
          ))}
          {!vendors.data && <p className="text-mini font-mono text-muted">loading vendors…</p>}
        </div>
      )}

      {active === 'industries' && (
        <div className="grid gap-2 md:grid-cols-2">
          {(industries.data?.rows ?? []).map((i) => (
            <article key={i.slug} className="surface-card p-3">
              <div className="flex items-center gap-2">
                <Factory size={14} className="text-muted" />
                <External href={`${sourceUrl}/industries/${i.slug}`} className="font-semibold text-heading">
                  {i.industry}
                </External>
              </div>
              {Array.isArray(i.trending_cves_30d) ? (
                <div className="mt-2 flex flex-wrap gap-1">
                  {i.trending_cves_30d.slice(0, 10).map((id) => (
                    <Link
                      key={id}
                      to={`/threatintel/cve/${encodeURIComponent(id)}`}
                      className="font-mono text-micro text-sky-600 hover:underline dark:text-sky-400"
                    >
                      {id}
                    </Link>
                  ))}
                </div>
              ) : (
                <p className="mt-2 text-micro text-muted">
                  {typeof i.trending_cves_30d === 'number'
                    ? `${i.trending_cves_30d} trending CVEs in 30d`
                    : 'No activity count published'}
                </p>
              )}
            </article>
          ))}
          {!industries.data && <p className="text-mini font-mono text-muted">loading industries…</p>}
        </div>
      )}

      {active === 'catalog' && (
        <div className="space-y-3">
          <div className="relative max-w-md">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" />
            <input
              value={catalogQ}
              onChange={(e) => {
                setCatalogQ(e.target.value);
                setCatalogPage(0);
              }}
              placeholder="Filter CVE id…"
              aria-label="Filter catalog by CVE id"
              className="w-full rounded-lg border border-line-1 bg-surface-100 py-1.5 pl-8 pr-3 font-mono text-mini text-fg placeholder:text-muted focus:border-sky-500 focus:outline-none"
            />
          </div>
          <p className="text-mini text-muted">
            {catalogRows.length.toLocaleString()} ids · catalog-only rows have no mirrored decision body
          </p>
          <div className="grid gap-1 sm:grid-cols-2 lg:grid-cols-3">
            {catalogSlice.map((c) => (
              <div key={c.id} className="surface-card flex items-center gap-2 px-2.5 py-1.5 text-mini">
                {mirrored.has(c.id) ? (
                  <Link
                    to={`/threatintel/cve/${encodeURIComponent(c.id)}`}
                    className="font-mono font-semibold text-heading hover:underline"
                  >
                    {c.id}
                  </Link>
                ) : (
                  <External href={`${sourceUrl}/cve/${c.id}`} className="font-mono text-muted">
                    {c.id}
                  </External>
                )}
                {mirrored.has(c.id) && <Chip tone="good">mirrored</Chip>}
                {c.lastmod && <span className="ml-auto text-micro text-muted">{c.lastmod}</span>}
              </div>
            ))}
          </div>
          {catalogRows.length > 100 && (
            <div className="flex items-center justify-between text-mini">
              <button
                type="button"
                disabled={catalogPage === 0}
                onClick={() => setCatalogPage((p) => p - 1)}
                className="rounded border border-line-1 px-2 py-1 disabled:opacity-40"
              >
                ← previous
              </button>
              <span className="text-muted">
                page {catalogPage + 1} of {Math.ceil(catalogRows.length / 100)}
              </span>
              <button
                type="button"
                disabled={(catalogPage + 1) * 100 >= catalogRows.length}
                onClick={() => setCatalogPage((p) => p + 1)}
                className="rounded border border-line-1 px-2 py-1 disabled:opacity-40"
              >
                next →
              </button>
            </div>
          )}
          {!catalog.data && <p className="text-mini font-mono text-muted">loading catalog…</p>}
        </div>
      )}

      {data && (
        <p className="flex items-start gap-1.5 text-micro text-muted">
          <Wrench size={10} className="mt-0.5 shrink-0" /> {data.note}
        </p>
      )}
    </div>
  );

  if (bare) return body;
  return (
    <div className="mx-auto max-w-7xl px-4 py-6">
      <h1 className="mb-4 text-2xl font-bold text-heading">VulnSocial decision radar</h1>
      {body}
    </div>
  );
}
