/** Recon Sources — twelve integrated external recon/OSINT/AI-security surfaces,
 *  one tab per source. The CC0 asset-discovery mirror and the AI-honeypot feed are
 *  mirrored; offensive.agency and ScanMalware are proxied live; the rest are
 *  metadata catalogs with deep links. Tabs are deep-linkable with ?tab=<source-id>
 *  (the CveIntel/TelegramHub pattern) and each tab lazy-loads its own detail from
 *  GET /api/v1/recon-sources/sources/:id. */
import { useMemo, useState, type JSX } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  Activity,
  Bot,
  ExternalLink,
  FileCode2,
  Globe2,
  ListTree,
  Radar,
  Rss,
  ScanSearch,
  Search,
  Server,
  ShieldAlert,
} from 'lucide-react';
import { Github } from '../../components/brand-icons';
import { DataPageLayout } from '../../components/DataPageLayout';
import { PageMeta } from '../../components/PageMeta';
import { useDataFetch } from '../../hooks/useDataFetch';
import { sanitizeUrl } from '../../lib/sanitize-url';
import { AiSummaryCard } from '../../components/intel/AiSummaryCard';
import { PostAnalysisButton } from '../../components/threatintel/PostAnalysisButton';

interface Source {
  id: string;
  name: string;
  url: string;
  kind: string;
  license: string;
  access: string;
  summary: string;
  tags: string[];
}

interface NamedLink {
  name: string;
  url: string;
  category?: string;
  description?: string;
}

interface Index {
  generatedAt: string;
  counts: Record<string, number>;
  sources: Source[];
}

/** Shape of GET /api/v1/recon-sources/sources/:id — one source plus its own
 *  full data section (no sampling, unlike the index route). */
interface SourceDetail {
  source: Source;
  assetDiscovery?: { categories: string[]; entries: NamedLink[] };
  artexPot?: {
    repoUrl: string;
    license: string;
    note: string;
    honeypots: Array<{ name: string; klass: number; url: string }>;
  };
  aiHoneypot?: {
    feedUrl: string;
    homeUrl: string;
    note: string;
    detections: Array<{ title: string; url: string; date: string | null; summary: string }>;
  };
  offensiveAgency?: {
    apiBase: string;
    docsUrl: string;
    attribution: string;
    endpoints: Array<{ path: string; methods: string[]; summary: string }>;
  };
  scanmalware?: {
    apiBase: string;
    docsUrl: string;
    version: string | null;
    endpoints: Array<{ name: string; path: string }>;
    features: string[];
  };
  vulnlookup?: { baseUrl: string; openapiUrl: string; note: string; dashboards: string[] };
  offensiveAiIntel?: {
    sections: NamedLink[];
    articles: Array<{
      title: string;
      url: string;
      date: string | null;
      category: string | null;
      evidence: string | null;
      countries: string[];
      sectors: string[];
      tools: string[];
    }>;
  };
  artexSh?: { asOf: string; stats: Array<{ label: string; value: string }>; links: NamedLink[] };
  osintLink?: { categories: string[]; entries: NamedLink[] };
  maxintel?: { categories: string[]; tools: NamedLink[] };
  aitmpl?: { components: NamedLink[] };
  hackllm?: { note: string; pages: NamedLink[] };
}

interface OaStatus {
  data?: Record<string, unknown>;
}

interface OaHosts {
  data?: Array<{
    ip: string;
    active?: boolean;
    agents?: Array<{ name: string; level: string; slug: string }>;
    network?: { country?: string; org?: string; kind?: string };
    domains?: Array<{ name: string }>;
    last_seen?: string;
  }>;
  meta?: { total?: number };
}

interface SmRecent {
  results?: Array<{ scan_id: string; url: string; status: string; submitted_at: string; title?: string }>;
  pagination?: { total_items?: number };
}

/** Short labels keep twelve tabs on one or two lines; unknown/future sources
 *  fall back to their manifest name, so a new source gets a tab automatically. */
const LABELS: Record<string, string> = {
  'awesome-asset-discovery': 'Asset Discovery',
  artexpot: 'ArtexPot',
  'ai-honeypot': 'AI Honeypot',
  'offensive-agency': 'offensive.agency',
  'offensive-ai-intel': 'Offensive AI Intel',
  'artex-sh': 'ARTEX.sh',
  scanmalware: 'ScanMalware',
  maxintel: 'MaxIntel',
  'osint-link': 'OSINT.link',
  'vulnlookup-ndaal': 'VulnLookup',
  aitmpl: 'AI Templates',
  hackllm: 'HackLLM',
};

const ICONS: Record<string, typeof Radar> = {
  'awesome-asset-discovery': ListTree,
  artexpot: ShieldAlert,
  'ai-honeypot': Rss,
  'offensive-agency': Server,
  'offensive-ai-intel': Radar,
  'artex-sh': Github,
  scanmalware: ScanSearch,
  maxintel: FileCode2,
  'osint-link': Globe2,
  'vulnlookup-ndaal': Activity,
  aitmpl: Bot,
  hackllm: Bot,
};

function sourceIcon(source: Source): typeof Radar {
  return (
    ICONS[source.id] ??
    (source.kind === 'repo'
      ? Github
      : source.kind === 'api'
        ? Activity
        : source.kind === 'feed'
          ? Rss
          : source.kind === 'directory'
            ? ListTree
            : Globe2)
  );
}

const ACCESS_STYLE: Record<string, string> = {
  mirror: 'border-emerald-500/40 text-emerald-600 dark:text-emerald-400',
  live: 'border-sky-500/40 text-sky-600 dark:text-sky-400',
  feed: 'border-amber-500/40 text-amber-600 dark:text-amber-400',
  'deep-link': 'border-line-1 text-muted',
};

function Chip({ active, onClick, children }: { active: boolean; onClick: () => void; children: React.ReactNode }) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-pressed={active}
      className={`rounded-full border px-2.5 py-1 text-mini font-mono ${active ? 'border-sky-500/50 bg-sky-500/10 text-sky-700 dark:text-sky-300' : 'border-line-1 text-muted'}`}
    >
      {children}
    </button>
  );
}

function SearchBox({
  value,
  onChange,
  placeholder,
}: {
  value: string;
  onChange: (v: string) => void;
  placeholder: string;
}) {
  return (
    <div className="relative">
      <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" />
      <input
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        className="w-full rounded-lg border border-line-1 bg-surface-100 py-1.5 pl-8 pr-3 text-mini text-fg placeholder:text-muted focus:border-sky-500 focus:outline-none"
      />
    </div>
  );
}

function Upstream({ url, label = 'upstream' }: { url: string; label?: string }): JSX.Element {
  return (
    <a
      href={sanitizeUrl(url) ?? undefined}
      target="_blank"
      rel="noopener noreferrer"
      className="inline-flex items-center gap-1 text-micro text-sky-600 hover:underline dark:text-sky-400"
    >
      {label} <ExternalLink size={10} />
    </a>
  );
}

export default function ReconSources(): JSX.Element {
  const [params, setParams] = useSearchParams();
  const { data, loading, error } = useDataFetch<Index>({ url: '/api/v1/recon-sources/', ttl: 10 * 60_000 });

  // Derive the active tab from the URL on every render so back/forward, redirects
  // that append ?tab=, and manual URL edits all land on the right source.
  const sources = data?.sources ?? [];
  const urlTab = params.get('tab');
  const activeId = (urlTab && sources.some((s) => s.id === urlTab) ? urlTab : sources[0]?.id) ?? null;
  const active = sources.find((s) => s.id === activeId) ?? null;

  const selectTab = (id: string) => {
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        next.set('tab', id);
        return next;
      },
      { replace: true }
    );
  };

  return (
    <DataPageLayout
      backTo="/threatintel"
      icon={<Radar size={28} />}
      title="Recon Sources"
      description="Twelve external recon, OSINT and AI-security surfaces integrated in one place — one tab per source, mirrored where licences allow (CC0), proxied live where keyless APIs exist, deep-linked otherwise."
      maxWidthClass="max-w-7xl"
    >
      <PageMeta
        title="Recon Sources — asset discovery, AI honeypots, live intel APIs"
        description="Awesome Asset Discovery (CC0), ArtexPot, AI Honeypot detections, live offensive.agency + ScanMalware APIs, MaxIntel and OSINT.link — one tab per source."
        section="Threat Intel"
        canonicalPath="/threatintel/recon-sources"
      />

      {data && (
        <div className="mb-4 flex flex-wrap items-center gap-x-5 gap-y-2 text-mini text-muted">
          <span>
            <span className="font-mono font-semibold text-fg">{data.counts.sources}</span> sources
          </span>
          <span>
            <span className="font-mono font-semibold text-fg">{data.counts.assetDiscoveryEntries}</span> asset-discovery
            tools (CC0)
          </span>
          <span>
            <span className="font-mono font-semibold text-fg">{data.counts.osintLinkEntries}</span> directory links
          </span>
          <span>
            <span className="font-mono font-semibold text-fg">{data.counts.maxintelTools}</span> MaxIntel tools
          </span>
          <span>
            <span className="font-mono font-semibold text-fg">{data.counts.vulnlookupDashboards}</span> vulnlookup
            dashboards
          </span>
        </div>
      )}

      <div className="mb-5 flex flex-wrap gap-1.5" role="tablist" aria-label="Recon sources — one tab per source">
        {sources.map((s) => {
          const Icon = sourceIcon(s);
          return (
            <button
              key={s.id}
              type="button"
              role="tab"
              id={`recon-tab-${s.id}`}
              aria-controls={`recon-panel-${s.id}`}
              aria-selected={activeId === s.id}
              onClick={() => selectTab(s.id)}
              className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-mini font-medium ${activeId === s.id ? 'border-sky-500/50 bg-sky-500/10 text-sky-700 dark:text-sky-300' : 'border-line-1 text-muted hover:text-heading'}`}
            >
              <Icon size={13} /> {LABELS[s.id] ?? s.name}
            </button>
          );
        })}
      </div>

      {loading && !data && <p className="text-mini font-mono text-muted">loading the source catalog…</p>}
      {error && !data && <p className="text-mini text-rose-600 dark:text-rose-400">{error}</p>}
      {data && sources.length === 0 && (
        <p className="surface-card p-6 text-center text-mini text-muted">No sources in the manifest yet.</p>
      )}

      {active && <SourcePanel key={active.id} source={active} />}
    </DataPageLayout>
  );
}

function SourcePanel({ source }: { source: Source }): JSX.Element {
  const { data, loading, error } = useDataFetch<SourceDetail>({
    url: `/api/v1/recon-sources/sources/${encodeURIComponent(source.id)}`,
    ttl: 10 * 60_000,
  });

  return (
    <section
      id={`recon-panel-${source.id}`}
      role="tabpanel"
      aria-labelledby={`recon-tab-${source.id}`}
      className="space-y-4"
    >
      <div className="surface-card p-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-base font-semibold text-heading">{source.name}</h2>
              <span
                className={`rounded border px-1.5 py-0.5 font-mono text-micro ${ACCESS_STYLE[source.access] ?? ''}`}
              >
                {source.access}
              </span>
            </div>
            <div className="mt-0.5 font-mono text-micro text-muted">
              {source.kind} · {source.license}
            </div>
          </div>
          <span className="flex shrink-0 items-center gap-2">
            <PostAnalysisButton title={source.name} description={source.summary} source={source.name} />
            <Upstream url={source.url} />
          </span>
        </div>
        <p className="mt-2 text-mini text-muted">{source.summary}</p>
        <div className="mt-2 flex flex-wrap gap-1">
          {source.tags.map((t) => (
            <span key={t} className="rounded border border-line-1 px-1.5 py-0.5 text-micro text-muted">
              {t}
            </span>
          ))}
        </div>
      </div>

      {loading && !data && <p className="text-mini font-mono text-muted">loading this source…</p>}
      {error && !data && <p className="text-mini text-rose-600 dark:text-rose-400">{error}</p>}
      {data && <SourceBody detail={data} />}
    </section>
  );
}

function SourceBody({ detail }: { detail: SourceDetail }): JSX.Element {
  switch (detail.source.id) {
    case 'awesome-asset-discovery':
      return (
        <LinkSource
          entries={detail.assetDiscovery?.entries ?? []}
          categories={detail.assetDiscovery?.categories ?? []}
          note="Full mirror of RedHunt Labs' CC0 Awesome Asset Discovery list."
          sourceLabel={detail.source.name}
        />
      );
    case 'osint-link':
      return (
        <LinkSource
          entries={detail.osintLink?.entries ?? []}
          categories={detail.osintLink?.categories ?? []}
          note="Names and URLs mirrored from the OSINT.link directory; every entry deep-links upstream."
          sourceLabel={detail.source.name}
        />
      );
    case 'maxintel':
      return (
        <LinkSource
          entries={detail.maxintel?.tools ?? []}
          categories={detail.maxintel?.categories ?? []}
          note="Tool and guide catalog mirrored from the public llms.txt; each entry deep-links upstream."
          sourceLabel={detail.source.name}
        />
      );
    case 'aitmpl':
      return (
        <LinkSource
          entries={detail.aitmpl?.components ?? []}
          categories={[]}
          note="Component links sampled from the public marketplace homepage — no upstream code vendored."
          sourceLabel={detail.source.name}
        />
      );
    case 'artexpot':
      return <ArtexPotBody data={detail.artexPot} />;
    case 'ai-honeypot':
      return <AiHoneypotBody data={detail.aiHoneypot} />;
    case 'offensive-agency':
      return <OffensiveAgencyBody data={detail.offensiveAgency} />;
    case 'offensive-ai-intel':
      return <OffensiveAiIntelBody data={detail.offensiveAiIntel} />;
    case 'artex-sh':
      return <ArtexShBody data={detail.artexSh} />;
    case 'scanmalware':
      return <ScanMalwareBody data={detail.scanmalware} />;
    case 'vulnlookup-ndaal':
      return <VulnLookupBody data={detail.vulnlookup} />;
    case 'hackllm':
      return <HackllmBody data={detail.hackllm} />;
    default:
      return (
        <p className="surface-card p-4 text-mini text-muted">
          This source is deep-linked through its upstream link above.
        </p>
      );
  }
}

/** Shared searchable directory used by the four name/URL catalog sources. */
function LinkSource({
  entries,
  categories,
  note,
  sourceLabel = 'Recon source',
}: {
  entries: NamedLink[];
  categories: string[];
  note: string;
  sourceLabel?: string;
}): JSX.Element {
  const [q, setQ] = useState('');
  const [category, setCategory] = useState('all');
  const filtered = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return entries.filter(
      (e) =>
        (category === 'all' || e.category === category) &&
        (!needle || `${e.name} ${e.url} ${e.description ?? ''}`.toLowerCase().includes(needle))
    );
  }, [entries, category, q]);

  return (
    <div className="space-y-3">
      <p className="text-mini text-muted">
        {note} <span className="font-mono text-micro text-fg">{entries.length}</span> entries.
      </p>
      <SearchBox value={q} onChange={setQ} placeholder="Search names, URLs and descriptions…" />
      {categories.length > 0 && (
        <div className="flex flex-wrap gap-1.5">
          <Chip active={category === 'all'} onClick={() => setCategory('all')}>
            all
          </Chip>
          {categories.map((c) => (
            <Chip key={c} active={category === c} onClick={() => setCategory(c)}>
              {c}
            </Chip>
          ))}
        </div>
      )}
      {filtered.length > 0 && (
        <AiSummaryCard
          surface={`Recon Sources: ${sourceLabel}`}
          requireAdmin={false}
          autoFetch={false}
          items={filtered.slice(0, 20).map((e) => ({
            title: e.name,
            body: e.description ?? '',
            source: sourceLabel,
          }))}
        />
      )}
      <div className="grid gap-1.5 sm:grid-cols-2 lg:grid-cols-3">
        {filtered.map((e) => (
          <div key={`${e.url}-${e.name}`} className="surface-card p-2.5">
            <div className="flex items-start justify-between gap-2">
              <Upstream url={e.url} label={e.name} />
              <PostAnalysisButton
                compact
                title={e.name}
                description={e.description ?? e.category ?? ''}
                source={sourceLabel}
              />
            </div>
            {e.description && <p className="mt-1 line-clamp-2 text-micro text-muted">{e.description}</p>}
            {e.category && <div className="mt-1 font-mono text-micro text-muted">{e.category}</div>}
          </div>
        ))}
      </div>
      {filtered.length === 0 && (
        <p className="surface-card p-6 text-center text-mini text-muted">No entries match that filter.</p>
      )}
    </div>
  );
}

function ArtexPotBody({ data }: { data?: SourceDetail['artexPot'] }): JSX.Element {
  if (!data) return <Missing label="ArtexPot" />;
  return (
    <div className="space-y-3">
      <p className="text-mini text-muted">
        {data.note} <Upstream url={data.repoUrl} label={`${data.license} repo`} />
      </p>
      {data.honeypots.length > 0 && (
        <AiSummaryCard
          surface="Recon Sources: ArtexPot"
          requireAdmin={false}
          autoFetch={false}
          items={data.honeypots.slice(0, 20).map((h) => ({
            title: h.name,
            body: `Class ${h.klass} honeypot.`,
            source: 'ArtexPot',
          }))}
        />
      )}
      <div className="grid gap-2 sm:grid-cols-2">
        {data.honeypots.map((h) => (
          <div key={h.url} className="surface-card flex items-center justify-between gap-2 p-2.5">
            <span className="text-sm text-heading">{h.name}</span>
            <span className="flex items-center gap-2">
              <span className="rounded border border-line-1 px-1.5 py-0.5 font-mono text-micro text-muted">
                class {h.klass}
              </span>
              <PostAnalysisButton
                compact
                title={h.name}
                description={`Class ${h.klass} honeypot from ArtexPot.`}
                source="ArtexPot"
              />
              <Upstream url={h.url} label="" />
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

function AiHoneypotBody({ data }: { data?: SourceDetail['aiHoneypot'] }): JSX.Element {
  if (!data) return <Missing label="AI Honeypot" />;
  return (
    <div className="space-y-3">
      <p className="text-mini text-muted">
        {data.note} <Upstream url={data.homeUrl} label="upstream" /> · <Upstream url={data.feedUrl} label="Atom feed" />
      </p>
      {data.detections.length > 0 && (
        <AiSummaryCard
          surface="Recon Sources: AI Honeypot"
          requireAdmin={false}
          autoFetch={false}
          items={data.detections.slice(0, 20).map((d) => ({
            title: d.title,
            body: d.summary,
            source: 'AI Honeypot',
          }))}
        />
      )}
      <div className="space-y-1.5">
        {data.detections.map((d) => (
          <div key={d.url} className="surface-card p-2.5">
            <div className="flex flex-wrap items-baseline justify-between gap-3">
              <Upstream url={d.url} label={d.title} />
              <span className="flex shrink-0 items-center gap-2">
                <span className="font-mono text-micro text-muted">{d.date ?? ''}</span>
                <PostAnalysisButton compact title={d.title} description={d.summary} source="AI Honeypot" />
              </span>
            </div>
            {d.summary && <p className="mt-0.5 text-mini text-muted">{d.summary}</p>}
          </div>
        ))}
      </div>
    </div>
  );
}

function OffensiveAiIntelBody({ data }: { data?: SourceDetail['offensiveAiIntel'] }): JSX.Element {
  const [q, setQ] = useState('');
  if (!data) return <Missing label="Offensive AI Intel" />;
  const needle = q.trim().toLowerCase();
  const articles = data.articles.filter(
    (a) => !needle || `${a.title} ${a.category ?? ''} ${a.tools.join(' ')}`.toLowerCase().includes(needle)
  );
  return (
    <div className="space-y-3">
      <SearchBox value={q} onChange={setQ} placeholder="Search articles, category or tool…" />
      {articles.length > 0 && (
        <AiSummaryCard
          surface="Recon Sources: Offensive AI Intel"
          requireAdmin={false}
          autoFetch={false}
          items={articles.slice(0, 20).map((a) => ({
            title: a.title,
            body: `${a.category ?? ''} ${a.evidence ?? ''} ${a.tools.join(', ')}`.trim(),
            source: 'Offensive AI Intel',
          }))}
        />
      )}
      <div className="space-y-1.5">
        {articles.map((a) => (
          <div
            key={`${a.url}-${a.title}`}
            className="surface-card flex flex-wrap items-baseline justify-between gap-3 p-2.5"
          >
            <Upstream url={a.url} label={a.title} />
            <span className="flex shrink-0 items-center gap-2">
              <span className="font-mono text-micro text-muted">
                {a.date ?? ''} {a.evidence ? `· ${a.evidence}` : ''} {a.tools.length ? `· ${a.tools.join(', ')}` : ''}
              </span>
              <PostAnalysisButton
                compact
                title={a.title}
                description={`${a.category ?? ''} ${a.evidence ?? ''} ${a.tools.join(', ')}`.trim()}
                source="Offensive AI Intel"
              />
            </span>
          </div>
        ))}
        {articles.length === 0 && (
          <p className="surface-card p-6 text-center text-mini text-muted">No articles match that filter.</p>
        )}
      </div>
      <div className="flex flex-wrap gap-1.5">
        {data.sections.map((s) => (
          <Upstream key={s.url} url={s.url} label={s.name} />
        ))}
      </div>
    </div>
  );
}

function ArtexShBody({ data }: { data?: SourceDetail['artexSh'] }): JSX.Element {
  if (!data) return <Missing label="ARTEX.sh" />;
  return (
    <div className="space-y-3">
      <p className="text-mini text-muted">
        Tracker snapshot as of {data.asOf} — counts recorded at capture with deep links, not scraped live.
      </p>
      <div className="flex flex-wrap gap-2">
        {data.stats.map((s) => (
          <span key={s.label} className="surface-card px-3 py-2 text-mini text-muted">
            {s.label}: <span className="font-mono font-semibold text-fg">{s.value}</span>
          </span>
        ))}
        {data.links.map((l) => (
          <Upstream key={l.url} url={l.url} label={l.name} />
        ))}
      </div>
    </div>
  );
}

function OffensiveAgencyBody({ data }: { data?: SourceDetail['offensiveAgency'] }): JSX.Element {
  const oaStatus = useDataFetch<OaStatus>({ url: '/api/v1/recon-sources/offensive-agency/status', ttl: 5 * 60_000 });
  const oaHosts = useDataFetch<OaHosts>({
    url: '/api/v1/recon-sources/offensive-agency/hosts?limit=20',
    ttl: 5 * 60_000,
  });
  if (!data) return <Missing label="offensive.agency" />;
  const oa = oaStatus.data?.data;
  return (
    <div className="space-y-4">
      <p className="text-mini text-muted">
        {data.attribution} <Upstream url={data.docsUrl} label="API docs" />
      </p>
      {oa ? (
        <div className="flex flex-wrap gap-x-5 gap-y-1 text-mini text-muted">
          <span>
            <span className="font-mono font-semibold text-fg">{String(oa.hosts_active ?? '—')}</span> active hosts
          </span>
          <span>
            <span className="font-mono font-semibold text-fg">{String(oa.agents ?? '—')}</span> agent families tracked
          </span>
          <span>
            ref day <span className="font-mono text-fg">{String(oa.ref_day ?? '—')}</span>
          </span>
        </div>
      ) : (
        <p className="text-mini font-mono text-muted">{oaStatus.loading ? 'loading status…' : 'status unavailable'}</p>
      )}
      {(oaHosts.data?.data ?? []).length > 0 && (
        <AiSummaryCard
          surface="Recon Sources: offensive.agency Hosts"
          requireAdmin={false}
          autoFetch={false}
          items={(oaHosts.data?.data ?? []).slice(0, 20).map((h) => ({
            title: h.ip,
            body: `${h.network?.country ?? ''} ${h.network?.org ?? ''} ${(h.agents ?? []).map((a) => `${a.name} (${a.level})`).join(', ')}`.trim(),
            source: 'offensive.agency',
          }))}
        />
      )}
      <div className="space-y-1.5">
        {(oaHosts.data?.data ?? []).map((h) => (
          <div key={h.ip} className="surface-card flex flex-wrap items-baseline gap-x-3 gap-y-0.5 p-2.5">
            <span className="font-mono text-sm font-medium text-heading">{h.ip}</span>
            <span className="font-mono text-micro text-muted">
              {h.network?.country ?? ''} {h.network?.org ?? ''}
            </span>
            {(h.agents ?? []).map((a) => (
              <span key={a.slug} className="rounded border border-line-1 px-1.5 py-0.5 font-mono text-micro text-muted">
                {a.name} · {a.level}
              </span>
            ))}
            <span className="ml-auto font-mono text-micro text-muted">seen {h.last_seen ?? ''}</span>
            <PostAnalysisButton
              compact
              title={h.ip}
              description={`Honeypot-observed host in ${h.network?.country ?? 'unknown country'} (${h.network?.org ?? 'unknown org'}). Agents: ${(h.agents ?? []).map((a) => `${a.name} (${a.level})`).join(', ')}.`}
              source="offensive.agency"
            />
          </div>
        ))}
        {oaHosts.loading && !oaHosts.data && <p className="text-mini font-mono text-muted">loading hosts…</p>}
        {oaHosts.error && !oaHosts.data && (
          <p className="text-mini text-rose-600 dark:text-rose-400">{oaHosts.error}</p>
        )}
      </div>
      <details className="surface-card p-3">
        <summary className="cursor-pointer text-mini font-semibold text-heading">
          {data.endpoints.length} documented API endpoints
        </summary>
        <div className="mt-2 space-y-1">
          {data.endpoints.map((e) => (
            <div key={e.path} className="flex flex-wrap gap-x-2 text-micro text-muted">
              <code className="font-mono text-fg">{e.path}</code>
              <span className="font-mono">{e.methods.join(',')}</span>
              <span>{e.summary}</span>
            </div>
          ))}
        </div>
      </details>
    </div>
  );
}

function ScanMalwareBody({ data }: { data?: SourceDetail['scanmalware'] }): JSX.Element {
  const recent = useDataFetch<SmRecent>({ url: '/api/v1/recon-sources/scanmalware/recent?limit=15', ttl: 60_000 });
  if (!data) return <Missing label="ScanMalware" />;
  return (
    <div className="space-y-4">
      <p className="text-mini text-muted">
        Live API v{data.version ?? '—'}. Submissions go direct to upstream — this proxy is read-only.{' '}
        <Upstream url={data.docsUrl} label="API docs" />
      </p>
      {(recent.data?.results ?? []).length > 0 && (
        <AiSummaryCard
          surface="Recon Sources: ScanMalware Recent"
          requireAdmin={false}
          autoFetch={false}
          items={(recent.data?.results ?? []).slice(0, 20).map((r) => ({
            title: r.url,
            body: `Scan ${r.scan_id}, status ${r.status}${r.title ? `, ${r.title}` : ''}`,
            source: 'ScanMalware',
          }))}
        />
      )}
      <div className="space-y-1.5">
        {(recent.data?.results ?? []).map((r) => (
          <div key={r.scan_id} className="surface-card flex flex-wrap items-baseline gap-x-3 gap-y-0.5 p-2.5">
            <Upstream url={`https://scanmalware.com/scan/${r.scan_id}`} label={r.url} />
            <span className="font-mono text-micro text-muted">{r.status}</span>
            <span className="ml-auto font-mono text-micro text-muted">
              {r.submitted_at.slice(0, 16).replace('T', ' ')}
            </span>
            <PostAnalysisButton
              compact
              title={r.url}
              description={`ScanMalware scan ${r.scan_id} of ${r.url}, status ${r.status}${r.title ? `, ${r.title}` : ''}.`}
              source="ScanMalware"
            />
          </div>
        ))}
        {recent.loading && !recent.data && <p className="text-mini font-mono text-muted">loading recent scans…</p>}
        {recent.error && !recent.data && <p className="text-mini text-rose-600 dark:text-rose-400">{recent.error}</p>}
      </div>
      <details className="surface-card p-3">
        <summary className="cursor-pointer text-mini font-semibold text-heading">
          {data.endpoints.length} REST endpoints
        </summary>
        <div className="mt-2 flex flex-wrap gap-1.5">
          {data.endpoints.map((e) => (
            <code key={e.name} className="rounded border border-line-1 px-2 py-1 font-mono text-micro text-muted">
              {e.name}: {e.path}
            </code>
          ))}
        </div>
      </details>
      <p className="text-micro text-muted">{data.features.join(' · ')}</p>
    </div>
  );
}

function VulnLookupBody({ data }: { data?: SourceDetail['vulnlookup'] }): JSX.Element {
  if (!data) return <Missing label="Vulnerability-Lookup" />;
  const entries: NamedLink[] = data.dashboards.map((d) => ({
    name: d,
    url: `${data.baseUrl}/dashboards/${d}`,
    category: 'dashboards',
  }));
  return (
    <div className="space-y-3">
      <p className="text-mini text-muted">
        {data.note} Route shape: <code className="font-mono text-micro">/dashboards/&#123;source&#125;</code>.{' '}
        <Upstream url={data.openapiUrl} label="OpenAPI spec" />
      </p>
      <LinkSource
        entries={entries}
        categories={[]}
        note="Vendor and advisory dashboards."
        sourceLabel="Vulnerability-Lookup"
      />
    </div>
  );
}

function HackllmBody({ data }: { data?: SourceDetail['hackllm'] }): JSX.Element {
  if (!data) return <Missing label="HackLLM" />;
  return (
    <div className="space-y-3">
      <p className="text-mini text-muted">{data.note}</p>
      <div className="flex flex-wrap gap-1.5">
        {data.pages.map((p) => (
          <span key={p.url} className="surface-card inline-flex items-center gap-2 px-3 py-2">
            <span className="text-mini text-heading">{p.name}</span>
            <Upstream url={p.url} label="" />
          </span>
        ))}
      </div>
    </div>
  );
}

function Missing({ label }: { label: string }): JSX.Element {
  return <p className="surface-card p-4 text-mini text-muted">{label} data is not available in this manifest build.</p>;
}
