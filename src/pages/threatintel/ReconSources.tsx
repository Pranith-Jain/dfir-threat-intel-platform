/** Recon Sources — twelve integrated external recon/OSINT/AI-security surfaces.
 *  CC0 asset-discovery mirror + AI-honeypot feed are mirrored; offensive.agency and
 *  ScanMalware are proxied live; the rest are metadata catalogs with deep links. */
import { useMemo, useState, type JSX } from 'react';
import { Activity, ExternalLink, Globe2, ListTree, Radar, Search, ShieldAlert } from 'lucide-react';
import { DataPageLayout } from '../../components/DataPageLayout';
import { PageMeta } from '../../components/PageMeta';
import { useDataFetch } from '../../hooks/useDataFetch';
import { sanitizeUrl } from '../../lib/sanitize-url';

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
  assetDiscovery: { categories: string[]; sample: NamedLink[] };
  artexPot: {
    repoUrl: string;
    license: string;
    note: string;
    honeypots: Array<{ name: string; klass: number; url: string }>;
  };
  aiHoneypot: {
    feedUrl: string;
    homeUrl: string;
    detections: Array<{ title: string; url: string; date: string | null; summary: string }>;
  };
  offensiveAgency: {
    apiBase: string;
    docsUrl: string;
    attribution: string;
    endpoints: Array<{ path: string; methods: string[]; summary: string }>;
  };
  scanmalware: {
    apiBase: string;
    docsUrl: string;
    endpoints: Array<{ name: string; path: string }>;
    features: string[];
  };
  vulnlookup: { baseUrl: string; openapiUrl: string; dashboards: string[] };
  offensiveAiIntel: {
    sections: NamedLink[];
    articles: Array<{
      title: string;
      url: string;
      date: string | null;
      category: string | null;
      evidence: string | null;
      tools: string[];
    }>;
  };
  artexSh: { asOf: string; stats: Array<{ label: string; value: string }>; links: NamedLink[] };
  hackllm: { note: string; pages: NamedLink[] };
}

interface EntryList {
  count: number;
  total: number;
  categories: string[];
  entries?: NamedLink[];
  tools?: NamedLink[];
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

type Tab = 'sources' | 'asset' | 'agents' | 'directory' | 'live';

const TABS: Array<{ id: Tab; label: string; icon: typeof Radar }> = [
  { id: 'sources', label: 'Sources', icon: Radar },
  { id: 'asset', label: 'Asset Discovery', icon: ListTree },
  { id: 'agents', label: 'AI Agents & Honeypots', icon: ShieldAlert },
  { id: 'directory', label: 'OSINT Directory', icon: Globe2 },
  { id: 'live', label: 'Live APIs', icon: Activity },
];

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

export default function ReconSources(): JSX.Element {
  const [tab, setTab] = useState<Tab>('sources');
  const { data, loading, error } = useDataFetch<Index>({ url: '/api/v1/recon-sources/', ttl: 10 * 60_000 });

  return (
    <DataPageLayout
      backTo="/threatintel"
      icon={<Radar size={28} />}
      title="Recon Sources"
      description="Twelve external recon, OSINT and AI-security surfaces integrated in one place — mirrored where licences allow (CC0), proxied live where keyless APIs exist, deep-linked otherwise."
      maxWidthClass="max-w-7xl"
    >
      <PageMeta
        title="Recon Sources — asset discovery, AI honeypots, live intel APIs"
        description="Integrated catalog of Awesome Asset Discovery (CC0), ArtexPot, AI Honeypot detections, offensive.agency and ScanMalware live APIs, MaxIntel, OSINT.link and more."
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

      <div className="mb-5 flex flex-wrap gap-1.5" role="tablist" aria-label="Recon source sections">
        {TABS.map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            type="button"
            role="tab"
            aria-selected={tab === id}
            onClick={() => setTab(id)}
            className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-mini font-medium ${tab === id ? 'border-sky-500/50 bg-sky-500/10 text-sky-700 dark:text-sky-300' : 'border-line-1 text-muted hover:text-heading'}`}
          >
            <Icon size={13} /> {label}
          </button>
        ))}
      </div>

      {loading && !data && <p className="text-mini font-mono text-muted">loading the source catalog…</p>}
      {error && !data && <p className="text-mini text-rose-600 dark:text-rose-400">{error}</p>}

      {data && tab === 'sources' && <SourcesTab data={data} />}
      {data && tab === 'asset' && <AssetTab active={tab === 'asset'} />}
      {data && tab === 'agents' && <AgentsTab data={data} />}
      {data && tab === 'directory' && <DirectoryTab active={tab === 'directory'} />}
      {data && tab === 'live' && <LiveTab data={data} active={tab === 'live'} />}
    </DataPageLayout>
  );
}

function SourcesTab({ data }: { data: Index }): JSX.Element {
  const [q, setQ] = useState('');
  const [access, setAccess] = useState('all');
  const sources = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return data.sources.filter(
      (s) =>
        (access === 'all' || s.access === access) &&
        (!needle || `${s.name} ${s.summary} ${s.tags.join(' ')}`.toLowerCase().includes(needle))
    );
  }, [data.sources, q, access]);

  return (
    <div className="space-y-4">
      <div className="space-y-2">
        <SearchBox value={q} onChange={setQ} placeholder="Search sources by name, tag or capability…" />
        <div className="flex flex-wrap gap-1.5">
          <Chip active={access === 'all'} onClick={() => setAccess('all')}>
            all ({data.sources.length})
          </Chip>
          {['mirror', 'live', 'feed', 'deep-link'].map((a) => (
            <Chip key={a} active={access === a} onClick={() => setAccess(a)}>
              {a} ({data.sources.filter((s) => s.access === a).length})
            </Chip>
          ))}
        </div>
      </div>
      <div className="grid gap-2 md:grid-cols-2 lg:grid-cols-3">
        {sources.map((s) => (
          <div key={s.id} className="surface-card flex flex-col p-3">
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="text-sm font-semibold text-heading">{s.name}</div>
                <div className="mt-0.5 font-mono text-micro text-muted">
                  {s.kind} · {s.license}
                </div>
              </div>
              <span
                className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-micro ${ACCESS_STYLE[s.access] ?? ''}`}
              >
                {s.access}
              </span>
            </div>
            <p className="mt-2 flex-1 text-mini text-muted">{s.summary}</p>
            <div className="mt-2 flex flex-wrap gap-1">
              {s.tags.slice(0, 4).map((t) => (
                <span key={t} className="rounded border border-line-1 px-1.5 py-0.5 text-micro text-muted">
                  {t}
                </span>
              ))}
            </div>
            <a
              href={sanitizeUrl(s.url) ?? undefined}
              target="_blank"
              rel="noopener noreferrer"
              className="mt-2 inline-flex items-center gap-1 text-micro text-sky-600 hover:underline dark:text-sky-400"
            >
              upstream <ExternalLink size={10} />
            </a>
          </div>
        ))}
      </div>
      {sources.length === 0 && (
        <p className="surface-card p-6 text-center text-mini text-muted">No sources match that filter.</p>
      )}
    </div>
  );
}

function AssetTab({ active }: { active: boolean }): JSX.Element {
  const { data, loading, error } = useDataFetch<EntryList>({
    url: active ? '/api/v1/recon-sources/asset-discovery?limit=500' : null,
    ttl: 10 * 60_000,
  });
  const [q, setQ] = useState('');
  const [category, setCategory] = useState('all');
  const entries = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return (data?.entries ?? []).filter(
      (e) =>
        (category === 'all' || e.category === category) &&
        (!needle || `${e.name} ${e.url} ${e.description ?? ''}`.toLowerCase().includes(needle))
    );
  }, [data?.entries, category, q]);

  return (
    <div className="space-y-3">
      <p className="text-mini text-muted">
        Full mirror of RedHunt Labs&apos; <strong>CC0</strong> Awesome Asset Discovery list —{' '}
        {data ? `${data.total} resources in ${data.categories.length} categories` : 'loading…'}.
      </p>
      <SearchBox value={q} onChange={setQ} placeholder="Search tools, URLs, descriptions…" />
      <div className="flex flex-wrap gap-1.5">
        <Chip active={category === 'all'} onClick={() => setCategory('all')}>
          all
        </Chip>
        {(data?.categories ?? []).map((c) => (
          <Chip key={c} active={category === c} onClick={() => setCategory(c)}>
            {c}
          </Chip>
        ))}
      </div>
      {loading && !data && <p className="text-mini font-mono text-muted">loading the CC0 list…</p>}
      {error && !data && <p className="text-mini text-rose-600 dark:text-rose-400">{error}</p>}
      <div className="space-y-1.5">
        {entries.map((e) => (
          <div key={e.url + e.name} className="surface-card flex items-baseline justify-between gap-3 p-2.5">
            <div className="min-w-0">
              <a
                href={sanitizeUrl(e.url) ?? undefined}
                target="_blank"
                rel="noopener noreferrer"
                className="text-sm font-medium text-sky-600 hover:underline dark:text-sky-400"
              >
                {e.name}
              </a>
              {e.description && <span className="ml-2 text-mini text-muted">{e.description}</span>}
            </div>
            <span className="shrink-0 font-mono text-micro text-muted">{e.category}</span>
          </div>
        ))}
      </div>
      {data && entries.length === 0 && (
        <p className="surface-card p-6 text-center text-mini text-muted">No tools match that filter.</p>
      )}
    </div>
  );
}

function AgentsTab({ data }: { data: Index }): JSX.Element {
  return (
    <div className="space-y-6">
      <section>
        <h2 className="mb-2 flex items-center gap-2 text-sm font-semibold text-heading">
          <ShieldAlert size={15} /> AI Honeypot — caught agents
          <a
            href={sanitizeUrl(data.aiHoneypot.homeUrl) ?? undefined}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1 text-micro font-normal text-sky-600 hover:underline dark:text-sky-400"
          >
            upstream <ExternalLink size={10} />
          </a>
        </h2>
        <div className="space-y-1.5">
          {data.aiHoneypot.detections.map((d) => (
            <div key={d.url} className="surface-card p-2.5">
              <div className="flex items-baseline justify-between gap-3">
                <a
                  href={sanitizeUrl(d.url) ?? undefined}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-sm font-medium text-sky-600 hover:underline dark:text-sky-400"
                >
                  {d.title}
                </a>
                <span className="shrink-0 font-mono text-micro text-muted">{d.date ?? ''}</span>
              </div>
              {d.summary && <p className="mt-0.5 text-mini text-muted">{d.summary}</p>}
            </div>
          ))}
        </div>
      </section>

      <section>
        <h2 className="mb-2 text-sm font-semibold text-heading">
          ArtexPot honeypots{' '}
          <span className="font-mono text-micro font-normal text-muted">
            (PolyForm Noncommercial — names &amp; links only)
          </span>
        </h2>
        <div className="grid gap-2 sm:grid-cols-2">
          {data.artexPot.honeypots.map((h) => (
            <div key={h.url} className="surface-card flex items-center justify-between gap-2 p-2.5">
              <span className="text-sm text-heading">{h.name}</span>
              <span className="flex items-center gap-2">
                <span className="rounded border border-line-1 px-1.5 py-0.5 font-mono text-micro text-muted">
                  class {h.klass}
                </span>
                <a
                  href={sanitizeUrl(h.url) ?? undefined}
                  target="_blank"
                  rel="noopener noreferrer"
                  aria-label={`Open ${h.name} on GitHub`}
                  className="text-muted hover:text-heading"
                >
                  <ExternalLink size={13} />
                </a>
              </span>
            </div>
          ))}
        </div>
      </section>

      <section>
        <h2 className="mb-2 text-sm font-semibold text-heading">ARTEX.sh tracker (as of {data.artexSh.asOf})</h2>
        <div className="flex flex-wrap gap-2">
          {data.artexSh.stats.map((s) => (
            <span key={s.label} className="surface-card px-3 py-2 text-mini text-muted">
              {s.label}: <span className="font-mono font-semibold text-fg">{s.value}</span>
            </span>
          ))}
          {data.artexSh.links.map((l) => (
            <a
              key={l.url}
              href={sanitizeUrl(l.url) ?? undefined}
              target="_blank"
              rel="noopener noreferrer"
              className="surface-card inline-flex items-center gap-1 px-3 py-2 text-mini text-sky-600 hover:underline dark:text-sky-400"
            >
              {l.name} <ExternalLink size={11} />
            </a>
          ))}
        </div>
      </section>

      <section>
        <h2 className="mb-2 text-sm font-semibold text-heading">Offensive AI Intel — latest tracked articles</h2>
        <div className="space-y-1.5">
          {data.offensiveAiIntel.articles.slice(0, 6).map((a) => (
            <div key={a.url + a.title} className="surface-card flex items-baseline justify-between gap-3 p-2.5">
              <a
                href={sanitizeUrl(a.url) ?? undefined}
                target="_blank"
                rel="noopener noreferrer"
                className="text-sm text-sky-600 hover:underline dark:text-sky-400"
              >
                {a.title}
              </a>
              <span className="shrink-0 font-mono text-micro text-muted">
                {a.date ?? ''} {a.tools.length ? `· ${a.tools.join(', ')}` : ''}
              </span>
            </div>
          ))}
        </div>
        <div className="mt-2 flex flex-wrap gap-1.5">
          {data.offensiveAiIntel.sections.map((s) => (
            <a
              key={s.url}
              href={sanitizeUrl(s.url) ?? undefined}
              target="_blank"
              rel="noopener noreferrer"
              className="rounded-full border border-line-1 px-2.5 py-1 text-micro text-muted hover:text-heading"
            >
              {s.name}
            </a>
          ))}
        </div>
      </section>

      <section>
        <h2 className="mb-2 text-sm font-semibold text-heading">
          HackLLM{' '}
          <span className="font-mono text-micro font-normal text-muted">(links only — prompt bodies not mirrored)</span>
        </h2>
        <div className="flex flex-wrap gap-1.5">
          {data.hackllm.pages.map((p) => (
            <a
              key={p.url}
              href={sanitizeUrl(p.url) ?? undefined}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 rounded-full border border-line-1 px-2.5 py-1 text-micro text-muted hover:text-heading"
            >
              {p.name} <ExternalLink size={10} />
            </a>
          ))}
        </div>
        <p className="mt-1 text-micro text-muted">{data.hackllm.note}</p>
      </section>
    </div>
  );
}

function DirectoryTab({ active }: { active: boolean }): JSX.Element {
  const [which, setWhich] = useState<'osint' | 'maxintel'>('osint');
  const [q, setQ] = useState('');
  const [category, setCategory] = useState('all');
  const osint = useDataFetch<EntryList>({
    url: active && which === 'osint' ? '/api/v1/recon-sources/directory?limit=500' : null,
    ttl: 10 * 60_000,
  });
  const maxintel = useDataFetch<EntryList>({
    url: active && which === 'maxintel' ? '/api/v1/recon-sources/maxintel?limit=500' : null,
    ttl: 10 * 60_000,
  });
  const current = which === 'osint' ? osint : maxintel;
  const rows = useMemo(
    () => (which === 'osint' ? (osint.data?.entries ?? []) : (maxintel.data?.tools ?? [])),
    [which, osint.data, maxintel.data]
  );

  const filtered = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return rows.filter(
      (e) =>
        (category === 'all' || e.category === category) &&
        (!needle || `${e.name} ${e.url}`.toLowerCase().includes(needle))
    );
  }, [rows, category, q]);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-1.5">
        <Chip
          active={which === 'osint'}
          onClick={() => {
            setWhich('osint');
            setCategory('all');
          }}
        >
          OSINT.link
        </Chip>
        <Chip
          active={which === 'maxintel'}
          onClick={() => {
            setWhich('maxintel');
            setCategory('all');
          }}
        >
          MaxIntel
        </Chip>
        <span className="ml-2 font-mono text-micro text-muted">
          {which === 'osint'
            ? `${current.data?.total ?? '…'} links (names/URLs mirrored, deep-linked)`
            : `${current.data?.total ?? '…'} tools & guides`}
        </span>
      </div>
      <SearchBox value={q} onChange={setQ} placeholder="Search the directory…" />
      <div className="flex flex-wrap gap-1.5">
        <Chip active={category === 'all'} onClick={() => setCategory('all')}>
          all
        </Chip>
        {(current.data?.categories ?? []).slice(0, 40).map((c) => (
          <Chip key={c} active={category === c} onClick={() => setCategory(c)}>
            {c}
          </Chip>
        ))}
      </div>
      {current.loading && !current.data && <p className="text-mini font-mono text-muted">loading the directory…</p>}
      {current.error && !current.data && <p className="text-mini text-rose-600 dark:text-rose-400">{current.error}</p>}
      <div className="grid gap-1.5 sm:grid-cols-2 lg:grid-cols-3">
        {filtered.slice(0, 240).map((e) => (
          <a
            key={e.url + e.name}
            href={sanitizeUrl(e.url) ?? undefined}
            target="_blank"
            rel="noopener noreferrer"
            className="surface-card block p-2.5 hover:border-sky-500/40"
          >
            <div className="truncate text-sm font-medium text-heading">{e.name}</div>
            <div className="truncate font-mono text-micro text-muted">{e.category}</div>
          </a>
        ))}
      </div>
      {current.data && filtered.length === 0 && (
        <p className="surface-card p-6 text-center text-mini text-muted">No entries match that filter.</p>
      )}
    </div>
  );
}

function LiveTab({ data, active }: { data: Index; active: boolean }): JSX.Element {
  const oaStatus = useDataFetch<OaStatus>({
    url: active ? '/api/v1/recon-sources/offensive-agency/status' : null,
    ttl: 5 * 60_000,
  });
  const oaHosts = useDataFetch<OaHosts>({
    url: active ? '/api/v1/recon-sources/offensive-agency/hosts?limit=20' : null,
    ttl: 5 * 60_000,
  });
  const smRecent = useDataFetch<SmRecent>({
    url: active ? '/api/v1/recon-sources/scanmalware/recent?limit=15' : null,
    ttl: 60_000,
  });

  const oa = oaStatus.data?.data;
  return (
    <div className="space-y-6">
      <section>
        <h2 className="mb-2 flex items-center gap-2 text-sm font-semibold text-heading">
          offensive.agency — exposed AI-agent hosts (live)
          <a
            href={sanitizeUrl(data.offensiveAgency.docsUrl) ?? undefined}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1 text-micro font-normal text-sky-600 hover:underline dark:text-sky-400"
          >
            API docs <ExternalLink size={10} />
          </a>
        </h2>
        {oa ? (
          <div className="mb-3 flex flex-wrap gap-x-5 gap-y-1 text-mini text-muted">
            <span>
              <span className="font-mono font-semibold text-fg">{String(oa.hosts_active ?? '—')}</span> active hosts
            </span>
            <span>
              <span className="font-mono font-semibold text-fg">{String(oa.agents ?? '—')}</span> agent families tracked
            </span>
            <span>
              ref day <span className="font-mono text-fg">{String(oa.ref_day ?? '—')}</span>
            </span>
            <span className="font-mono text-micro">{data.offensiveAgency.attribution}</span>
          </div>
        ) : (
          <p className="mb-3 text-mini font-mono text-muted">
            {oaStatus.loading ? 'loading status…' : 'status unavailable'}
          </p>
        )}
        <div className="space-y-1.5">
          {(oaHosts.data?.data ?? []).slice(0, 12).map((h) => (
            <div key={h.ip} className="surface-card flex flex-wrap items-baseline gap-x-3 gap-y-0.5 p-2.5">
              <span className="font-mono text-sm font-medium text-heading">{h.ip}</span>
              <span className="font-mono text-micro text-muted">
                {h.network?.country ?? ''} {h.network?.org ?? ''}
              </span>
              {(h.agents ?? []).map((a) => (
                <span
                  key={a.slug}
                  className="rounded border border-line-1 px-1.5 py-0.5 font-mono text-micro text-muted"
                >
                  {a.name} · {a.level}
                </span>
              ))}
              <span className="ml-auto font-mono text-micro text-muted">seen {h.last_seen ?? ''}</span>
            </div>
          ))}
          {oaHosts.loading && !oaHosts.data && <p className="text-mini font-mono text-muted">loading hosts…</p>}
          {oaHosts.error && !oaHosts.data && (
            <p className="text-mini text-rose-600 dark:text-rose-400">{oaHosts.error}</p>
          )}
        </div>
      </section>

      <section>
        <h2 className="mb-2 flex items-center gap-2 text-sm font-semibold text-heading">
          ScanMalware — recent public scans (live)
          <a
            href={sanitizeUrl(data.scanmalware.docsUrl) ?? undefined}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1 text-micro font-normal text-sky-600 hover:underline dark:text-sky-400"
          >
            API docs <ExternalLink size={10} />
          </a>
        </h2>
        <div className="space-y-1.5">
          {(smRecent.data?.results ?? []).slice(0, 10).map((r) => (
            <div key={r.scan_id} className="surface-card flex flex-wrap items-baseline gap-x-3 gap-y-0.5 p-2.5">
              <a
                href={sanitizeUrl(`https://scanmalware.com/scan/${r.scan_id}`) ?? undefined}
                target="_blank"
                rel="noopener noreferrer"
                className="max-w-full truncate font-mono text-mini text-sky-600 hover:underline dark:text-sky-400"
              >
                {r.url}
              </a>
              <span className="font-mono text-micro text-muted">{r.status}</span>
              <span className="ml-auto font-mono text-micro text-muted">
                {r.submitted_at.slice(0, 16).replace('T', ' ')}
              </span>
            </div>
          ))}
          {smRecent.loading && !smRecent.data && (
            <p className="text-mini font-mono text-muted">loading recent scans…</p>
          )}
          {smRecent.error && !smRecent.data && (
            <p className="text-mini text-rose-600 dark:text-rose-400">{smRecent.error}</p>
          )}
        </div>
        <p className="mt-2 text-micro text-muted">
          {data.scanmalware.endpoints.length} REST endpoints (scan, bulk, search, SMQL, brands, screenshots…).
          Submissions go direct to upstream — this proxy is read-only.
        </p>
      </section>

      <section>
        <h2 className="mb-2 flex items-center gap-2 text-sm font-semibold text-heading">
          Vulnerability-Lookup (ndaal) — vendor dashboards
          <a
            href={sanitizeUrl(data.vulnlookup.baseUrl) ?? undefined}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1 text-micro font-normal text-sky-600 hover:underline dark:text-sky-400"
          >
            upstream <ExternalLink size={10} />
          </a>
        </h2>
        <p className="mb-2 text-mini text-muted">
          HTML/htmx dashboards over 190+ CVE/CSAF/KEV/EPSS sources — no JSON API, so these deep-link. Route shapes:{' '}
          <code className="font-mono text-micro">{'/dashboards/{source}'}</code>
        </p>
        <div className="flex flex-wrap gap-1.5">
          {data.vulnlookup.dashboards.slice(0, 60).map((d) => (
            <a
              key={d}
              href={sanitizeUrl(`${data.vulnlookup.baseUrl}/dashboards/${d}`) ?? undefined}
              target="_blank"
              rel="noopener noreferrer"
              className="rounded-full border border-line-1 px-2.5 py-1 font-mono text-micro text-muted hover:text-heading"
            >
              {d}
            </a>
          ))}
        </div>
      </section>
    </div>
  );
}
