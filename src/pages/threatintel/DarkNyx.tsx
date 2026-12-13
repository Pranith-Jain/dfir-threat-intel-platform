/**
 * DarkNyx replica — a working in-site port of the public information
 * architecture of darknyx.com, built from a BOUNDED factual sample of its
 * keyless read APIs. The site's Terms prohibit republishing its data at scale,
 * so this page mirrors only ≤50 rows per surface, stores no page bodies,
 * screenshots, images or upstream prose, and deep-links everything upstream.
 * Onion addresses are displayed as text, never as links.
 */
import { useMemo, useState, type JSX } from 'react';
import { PageMeta } from '../../components/PageMeta';
import { AiSummaryCard } from '../../components/intel/AiSummaryCard';
import { PostAnalysisButton } from '../../components/threatintel/PostAnalysisButton';
import { useDataFetch } from '../../hooks/useDataFetch';
import { sanitizeUrl } from '../../lib/sanitize-url';
import { relativeAgo } from '../../lib/relativeTime';
import {
  Activity,
  Ban,
  BookOpen,
  Clock3,
  ExternalLink,
  Globe2,
  KeyRound,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShoppingBag,
  Swords,
  Wrench,
} from 'lucide-react';

type TabId = 'search' | 'ransomware' | 'telegram' | 'marketplace' | 'directory' | 'tools' | 'crypto' | 'safety' | 'pro';

interface CountItem {
  key: string;
  count: number;
}
interface DxIndex {
  generatedAt: string;
  sourceUrl: string;
  note: string;
  stats: {
    domainCount: number;
    pageCount: number;
    categories: CountItem[];
    ratings: CountItem[];
    discovery: CountItem[];
  };
  toolsStatus: Record<string, boolean>;
  counts: Record<string, number>;
  tabs: Array<{ id: TabId; label: string; path: string }>;
}

interface Victim {
  id: number | null;
  group: string | null;
  victim: string;
  discoveredAt: string | null;
  description: string | null;
  link: string | null;
  hasScreenshot: boolean;
  screenshotUrl: string | null;
}
interface RwFile {
  total: number;
  groups: Array<{ group: string; count: number }>;
  victims: Victim[];
}
interface GroupInfo {
  group: string;
  mirrors: { total: number; available: number; chat: number; adminPanel: number; fileShare: number; preview: number };
  scrapedFrom: string | null;
  scrapedTo: string | null;
  victimHits: number;
}
interface GroupsFile {
  groups: GroupInfo[];
}

interface Channel {
  channel: string;
  postsInWindow: number;
  visiblePosts: number;
  lastPostAt: string | null;
}
interface Post {
  channel: string | null;
  postedAt: string | null;
  url: string | null;
  snippet: string | null;
  indicators: string[];
  hashtags: string[];
  linkHosts: string[];
  attachments: Array<{ kind: string; count: number }>;
}
interface TgFile {
  windowDays: number;
  channels: Channel[];
  posts: Post[];
}

interface Trend {
  domain: string;
  currency: string;
  count: number;
  avgPrice: number | null;
  minPrice: number | null;
  maxPrice: number | null;
}
interface HistoryPoint {
  day: string;
  pages: number;
  domains: number;
  median: number | null;
}
interface History {
  category: string | null;
  currency: string | null;
  points: HistoryPoint[];
}
interface MpFile {
  trends: Trend[];
  history: History[];
}

interface Onion {
  host: string;
  title: string | null;
  type: string | null;
  label: string | null;
  severity: string | null;
  isUp: boolean;
  firstSeenAt: string | null;
  lastSeenAt: string | null;
  pageCount: number;
}
interface OnionsFile {
  total: number;
  facets: Record<string, CountItem[]>;
  results: Onion[];
}

interface SearchResult {
  title: string | null;
  domain: string | null;
  category: string | null;
  label: string | null;
  severity: string | null;
  isUp: boolean;
  snippet: string | null;
}
interface SearchSample {
  q: string;
  total: number;
  sites: number;
  results: SearchResult[];
}
interface SearchesFile {
  queries: SearchSample[];
}

const TOOLS = [
  {
    id: 'url',
    label: 'URL / site safety checker',
    desc: 'Onion or clearnet URL: checks the crawl first, then a live check.',
    icon: Globe2,
  },
  {
    id: 'scam',
    label: 'Fake online shop checker',
    desc: 'Looks at domain age, payment method and operator signals for a shop link.',
    icon: ShoppingBag,
  },
  {
    id: 'scamText',
    label: 'Scam message checker',
    desc: 'Matches an SMS, DM or WhatsApp message against known scam patterns.',
    icon: ShieldAlert,
  },
  {
    id: 'job',
    label: 'Job & investment scam checker',
    desc: 'Flags upfront fees, reshipping asks and guaranteed returns in a pitch.',
    icon: BookOpen,
  },
  {
    id: 'email',
    label: 'Phishing email analyzer',
    desc: 'Reviews sender, wording, links and attachments in a pasted email.',
    icon: KeyRound,
  },
  {
    id: 'qr',
    label: 'QR code checker',
    desc: 'Decodes a QR image and safety-checks the embedded URL before you scan.',
    icon: Search,
  },
  {
    id: 'shop',
    label: 'Breach & credential exposure checker',
    desc: 'Checks an email against crawled leak-dump pages; the address is hashed before checking.',
    icon: ShieldCheck,
  },
  {
    id: 'image',
    label: 'File metadata scrubber',
    desc: 'Shows what a photo reveals (location, camera, time) and produces a cleaned copy in memory.',
    icon: Ban,
  },
  {
    id: 'tor',
    label: 'Tor Browser configuration checker',
    desc: 'Reports what a site can still see when you browse through Tor Browser.',
    icon: Wrench,
  },
];

const SAFETY = [
  'Safety labels are automatic classifications, not manual reviews or verdicts; treat them as one weak signal.',
  'Onion addresses are shown as text only. Copy them into Tor Browser deliberately — this page never turns them into links.',
  'Ransomware leak-site entries are claims by criminal actors; victim names and descriptions are unverified.',
  'Assume a "Verified" label can still be harmful and a "Dangerous" label can still be wrong.',
  'Never pay, download or reuse credentials from anything you find here; verify independently before acting.',
  'The upstream masks personal data in leak results by default. Do not try to re-identify people from samples.',
];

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

function Pill({ active, onClick, children }: { active: boolean; onClick: () => void; children: React.ReactNode }) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-pressed={active}
      className={`rounded-full border px-2.5 py-1 text-mini transition-colors ${active ? 'border-rose-500/50 bg-rose-500/10 text-rose-700 dark:text-rose-300' : 'border-line-1 text-muted hover:text-heading'}`}
    >
      {children}
    </button>
  );
}

function LabelChip({ label, severity }: { label: string | null; severity?: string | null }) {
  const tone =
    label === 'Verified'
      ? 'border-emerald-500/40 text-emerald-700 dark:text-emerald-300'
      : label === 'Dangerous' || severity === 'bad'
        ? 'border-rose-500/40 text-rose-700 dark:text-rose-300'
        : label === 'Suspicious'
          ? 'border-amber-500/40 text-amber-700 dark:text-amber-300'
          : 'border-line-1 text-muted';
  return <span className={`rounded border px-1.5 py-0.5 font-mono text-micro ${tone}`}>{label ?? 'Unrated'}</span>;
}

function Sparkline({ points, field }: { points: HistoryPoint[]; field: 'pages' | 'domains' }) {
  if (!points.length) return <span className="text-mini text-muted">no series</span>;
  const max = Math.max(1, ...points.map((p) => p[field]));
  const path = points
    .map((p, i) => `${(i / Math.max(1, points.length - 1)) * 100},${30 - (p[field] / max) * 26}`)
    .join(' ');
  return (
    <svg
      viewBox="0 0 100 32"
      preserveAspectRatio="none"
      className="h-10 w-full"
      role="img"
      aria-label={`${field} over ${points.length} days`}
    >
      <polyline
        points={path}
        fill="none"
        stroke="currentColor"
        strokeWidth="0.8"
        vectorEffect="non-scaling-stroke"
        className="text-sky-500"
      />
    </svg>
  );
}

export default function DarkNyx(): JSX.Element {
  const [active, setActive] = useState<TabId>('search');
  const [q, setQ] = useState('');
  const [type, setType] = useState('all');
  const [label, setLabel] = useState('all');
  const [status, setStatus] = useState('all');
  const [group, setGroup] = useState('all');
  const [sampleQuery, setSampleQuery] = useState(0);

  const { data, loading, error } = useDataFetch<DxIndex>({ url: '/data/darknyx/index.json', ttl: 30 * 60_000 });
  const ransomware = useDataFetch<RwFile>({
    url: active === 'ransomware' || active === 'search' ? '/data/darknyx/ransomware.json' : null,
    ttl: 30 * 60_000,
  });
  const telegram = useDataFetch<TgFile>({
    url: active === 'telegram' || active === 'search' ? '/data/darknyx/telegram.json' : null,
    ttl: 30 * 60_000,
  });
  const marketplace = useDataFetch<MpFile>({
    url: active === 'marketplace' ? '/data/darknyx/marketplace.json' : null,
    ttl: 60 * 60_000,
  });
  const onions = useDataFetch<OnionsFile>({
    url: active === 'directory' || active === 'search' ? '/data/darknyx/onions.json' : null,
    ttl: 30 * 60_000,
  });
  const groups = useDataFetch<GroupsFile>({
    url: active === 'ransomware' ? '/data/darknyx/groups.json' : null,
    ttl: 30 * 60_000,
  });
  const searches = useDataFetch<SearchesFile>({
    url: active === 'search' ? '/data/darknyx/search.json' : null,
    ttl: 60 * 60_000,
  });
  const sourceUrl = data?.sourceUrl ?? 'https://darknyx.com';
  const tabPath = (id: TabId) => data?.tabs.find((t) => t.id === id)?.path ?? '/';

  const onionRows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return (onions.data?.results ?? []).filter((o) => {
      if (type !== 'all' && o.type !== type) return false;
      if (label !== 'all' && o.label !== label) return false;
      if (status === 'up' && !o.isUp) return false;
      if (status === 'down' && o.isUp) return false;
      if (needle && !`${o.title ?? ''} ${o.host} ${o.type ?? ''}`.toLowerCase().includes(needle)) return false;
      return true;
    });
  }, [onions.data?.results, q, type, label, status]);

  const victimRows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return (ransomware.data?.victims ?? []).filter((v) => {
      if (group !== 'all' && v.group !== group) return false;
      if (needle && !`${v.group ?? ''} ${v.victim} ${v.description ?? ''}`.toLowerCase().includes(needle)) return false;
      return true;
    });
  }, [ransomware.data?.victims, group, q]);

  const anySearch = active === 'search';

  return (
    <div className="mx-auto max-w-7xl space-y-4 px-4 py-6">
      <PageMeta
        title="DarkNyx — dark web search & threat intel replica"
        description="A working in-site replica of DarkNyx's public surfaces, built from a bounded factual sample with every record deep-linked upstream."
        section="Threat Intel"
        canonicalPath="/threatintel/darknyx"
      />

      <div>
        <div className="flex flex-wrap items-center gap-2">
          <h1 className="text-2xl font-bold text-heading">DarkNyx replica</h1>
          <External href={sourceUrl} className="text-mini">
            darknyx.com
          </External>
        </div>
        <p className="mt-1 max-w-3xl text-mini text-muted">
          Dark web search engine and threat-intelligence shell from NexVision Lab — ransomware leak tracking, public
          Telegram channels, marketplace pricing, an onion directory and personal-safety checkers. This is a sampled
          replica, not a full crawl.
        </p>
      </div>

      {data && (
        <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-mini text-muted">
          <span>
            <span className="font-mono font-semibold text-fg">{data.stats.domainCount.toLocaleString()}</span> onion
            domains indexed upstream
          </span>
          <span>
            <span className="font-mono font-semibold text-fg">{data.stats.pageCount.toLocaleString()}</span> pages
            crawled
          </span>
          <span>
            <span className="font-mono font-semibold text-fg">{data.counts.onions}</span> onions in sample
          </span>
          <span>mirrored {relativeAgo(data.generatedAt)}</span>
        </div>
      )}

      <div className="flex flex-wrap items-center gap-1.5" role="tablist" aria-label="DarkNyx surfaces">
        {(
          data?.tabs ?? [
            { id: 'search', label: 'Search', path: '/' },
            { id: 'ransomware', label: 'Ransomware', path: '/?tab=ransomware' },
            { id: 'telegram', label: 'Telegram', path: '/?tab=telegram' },
            { id: 'marketplace', label: 'Marketplace', path: '/?tab=marketplace' },
            { id: 'directory', label: 'Onion Directory', path: '/onion-directory/' },
            { id: 'tools', label: 'Tools', path: '/?tab=tools' },
            { id: 'crypto', label: 'Crypto Tracer', path: '/?tab=crypto' },
            { id: 'safety', label: 'Safety Guide', path: '/safety-guide/' },
            { id: 'pro', label: 'Alerts & API', path: '/pro/' },
          ]
        ).map((t) => (
          <Pill key={t.id} active={active === t.id} onClick={() => setActive(t.id)}>
            {t.label}
          </Pill>
        ))}
      </div>

      {loading && !data && <p className="text-mini font-mono text-muted">loading DarkNyx snapshot…</p>}
      {error && !data && <p className="text-mini text-rose-600 dark:text-rose-400">{error}</p>}

      {anySearch && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative min-w-[240px] flex-1">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" />
              <input
                value={q}
                onChange={(e) => setQ(e.target.value)}
                placeholder="Search the local sample (or open full search upstream)…"
                aria-label="Search DarkNyx sample"
                className="w-full rounded-lg border border-line-1 bg-surface-100 py-1.5 pl-8 pr-3 text-mini text-fg placeholder:text-muted focus:border-sky-500 focus:outline-none"
              />
            </div>
            <External href={`${sourceUrl}/?q=${encodeURIComponent(q || 'ransomware')}`} className="text-mini">
              full search upstream
            </External>
          </div>
          <div className="flex flex-wrap gap-2 text-mini">
            <select
              aria-label="Filter by type"
              value={type}
              onChange={(e) => setType(e.target.value)}
              className="rounded-lg border border-line-1 bg-surface-100 px-2 py-1.5 text-mini text-fg"
            >
              <option value="all">All types</option>
              {(data?.stats.categories ?? []).map((c) => (
                <option key={c.key} value={c.key}>
                  {c.key} ({c.count})
                </option>
              ))}
            </select>
            <select
              aria-label="Filter by safety label"
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              className="rounded-lg border border-line-1 bg-surface-100 px-2 py-1.5 text-mini text-fg"
            >
              <option value="all">All safety labels</option>
              {(onions.data?.facets.label ?? []).map((c) => (
                <option key={c.key} value={c.key}>
                  {c.key}
                </option>
              ))}
            </select>
            <Pill active={status === 'all'} onClick={() => setStatus('all')}>
              Any status
            </Pill>
            <Pill active={status === 'up'} onClick={() => setStatus('up')}>
              Up now
            </Pill>
            <Pill active={status === 'down'} onClick={() => setStatus('down')}>
              Down
            </Pill>
          </div>

          {onionRows.length > 0 && (
            <AiSummaryCard
              surface="DarkNyx Onion Sample"
              dayKey={data?.generatedAt?.slice(0, 10)}
              requireAdmin={false}
              autoFetch={false}
              items={onionRows.slice(0, 20).map((o) => ({
                title: o.title || o.host,
                body: `${o.host} - ${o.type ?? ''} - ${o.isUp ? 'up' : 'down'}`,
                source: 'DarkNyx',
              }))}
            />
          )}

          <div className="grid gap-3 lg:grid-cols-2">
            <section className="surface-card p-3">
              <h2 className="text-mini font-semibold text-heading">Onion sample ({onionRows.length})</h2>
              <ul className="mt-2 space-y-1.5">
                {onionRows.slice(0, 12).map((o) => (
                  <li key={o.host} className="rounded border border-line-1 px-2 py-1.5">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="truncate font-mono text-micro text-body" title={o.host}>
                        {o.host}
                      </span>
                      <LabelChip label={o.label} severity={o.severity} />
                      <span className="text-micro text-muted">
                        {o.isUp ? 'up' : 'down'} · {o.type}
                      </span>
                      <span className="ml-auto">
                        <PostAnalysisButton
                          compact
                          title={o.title || o.host}
                          description={`${o.host} - ${o.type ?? ''} - ${o.isUp ? 'up' : 'down'}`}
                          source="DarkNyx"
                        />
                      </span>
                    </div>
                    {o.title && (
                      <p className="mt-0.5 truncate text-micro text-muted" title={o.title}>
                        {o.title}
                      </p>
                    )}
                  </li>
                ))}
              </ul>
            </section>
            <section className="surface-card p-3">
              <h2 className="text-mini font-semibold text-heading">Ransomware victims ({victimRows.length})</h2>
              <ul className="mt-2 space-y-1.5">
                {victimRows.slice(0, 12).map((v) => (
                  <li key={v.id ?? v.victim} className="rounded border border-line-1 px-2 py-1.5">
                    <div className="flex flex-wrap items-center gap-1.5">
                      {v.screenshotUrl && (
                        <img
                          src={v.screenshotUrl}
                          alt=""
                          loading="lazy"
                          referrerPolicy="no-referrer"
                          onError={(e) => {
                            e.currentTarget.style.display = 'none';
                          }}
                          className="h-6 w-6 shrink-0 rounded object-cover"
                        />
                      )}
                      <span className="font-mono text-micro text-rose-600 dark:text-rose-300">{v.group}</span>
                      <span className="text-mini text-body">{v.victim}</span>
                      {v.discoveredAt && <span className="text-micro text-muted">{relativeAgo(v.discoveredAt)}</span>}
                    </div>
                    {v.link && (
                      <External href={v.link} className="text-micro">
                        RansomLook
                      </External>
                    )}
                  </li>
                ))}
              </ul>
            </section>
          </div>

          <section className="surface-card p-3">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-mini font-semibold text-heading">Public search sample</h2>
              {(searches.data?.queries ?? []).map((s, i) => (
                <Pill key={s.q} active={sampleQuery === i} onClick={() => setSampleQuery(i)}>
                  {s.q} ({s.total})
                </Pill>
              ))}
              <External
                href={`${sourceUrl}/?q=${encodeURIComponent(searches.data?.queries?.[sampleQuery]?.q ?? 'CVE')}`}
                className="ml-auto text-mini"
              >
                search upstream
              </External>
            </div>
            <ul className="mt-2 grid gap-1.5 md:grid-cols-2">
              {(searches.data?.queries?.[sampleQuery]?.results ?? []).map((r, i) => (
                <li key={`${r.domain}-${i}`} className="rounded border border-line-1 px-2 py-1.5">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="truncate font-mono text-micro text-body" title={r.domain ?? ''}>
                      {r.domain}
                    </span>
                    <LabelChip label={r.label} severity={r.severity} />
                    <span className="text-micro text-muted">
                      {r.category} · {r.isUp ? 'up' : 'down'}
                    </span>
                  </div>
                  {r.title && (
                    <p className="mt-0.5 truncate text-micro text-muted" title={r.title}>
                      {r.title}
                    </p>
                  )}
                  {r.snippet && <p className="mt-0.5 line-clamp-2 text-micro text-body">{r.snippet}</p>}
                </li>
              ))}
            </ul>
            <p className="mt-2 text-micro text-muted">
              Addresses are text, never links. Sample only — full results live upstream.
            </p>
          </section>
        </div>
      )}

      {active === 'ransomware' && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-1.5">
            <Pill active={group === 'all'} onClick={() => setGroup('all')}>
              all groups
            </Pill>
            {(ransomware.data?.groups ?? []).slice(0, 12).map((g) => (
              <Pill key={g.group} active={group === g.group} onClick={() => setGroup(g.group)}>
                {g.group} ({g.count})
              </Pill>
            ))}
            <External href={`${sourceUrl}${tabPath('ransomware')}`} className="ml-auto text-mini">
              full feed upstream
            </External>
          </div>
          <p className="text-mini text-muted">
            {(ransomware.data?.total ?? 0).toLocaleString()} victims tracked upstream · {victimRows.length} in sample ·
            entries are actor claims, not verified facts.
          </p>
          {victimRows.length > 0 && (
            <AiSummaryCard
              surface="DarkNyx Ransomware Victims"
              dayKey={data?.generatedAt?.slice(0, 10)}
              requireAdmin={false}
              autoFetch={false}
              items={victimRows.slice(0, 20).map((v) => ({
                title: v.victim,
                body: v.description ?? '',
                source: v.group ?? 'DarkNyx',
              }))}
            />
          )}
          <div className="grid gap-2 md:grid-cols-2">
            {victimRows.map((v) => (
              <article key={v.id ?? v.victim} className="surface-card p-3">
                <div className="flex flex-wrap items-center gap-1.5">
                  <Swords size={12} className="text-rose-500" />
                  <span className="font-mono text-mini text-rose-600 dark:text-rose-300">{v.group}</span>
                  <span className="text-mini font-semibold text-heading">{v.victim}</span>
                  {v.discoveredAt && (
                    <span className="ml-auto inline-flex items-center gap-1 text-micro text-muted">
                      <Clock3 size={10} />
                      {relativeAgo(v.discoveredAt)}
                    </span>
                  )}
                </div>
                {v.description && (
                  <p className="mt-2 line-clamp-3 text-mini leading-relaxed text-body">{v.description}</p>
                )}
                {v.screenshotUrl && (
                  <div className="mt-2 overflow-hidden rounded-lg border border-line-1 bg-surface-100/50">
                    <img
                      src={v.screenshotUrl}
                      alt={`Leak-site screenshot published for ${v.victim}`}
                      loading="lazy"
                      referrerPolicy="no-referrer"
                      onError={(e) => {
                        e.currentTarget.style.display = 'none';
                      }}
                      className="h-40 w-full object-cover object-top"
                    />
                    <p className="px-2 py-1 text-micro text-muted">
                      Screenshot hosted by DarkNyx ·{' '}
                      <External href={`${sourceUrl}${tabPath('ransomware')}`}>view upstream feed</External>
                    </p>
                  </div>
                )}
                <div className="mt-2 flex flex-wrap items-center gap-3 text-micro text-muted">
                  {v.link && <External href={v.link}>RansomLook group</External>}
                  <PostAnalysisButton
                    compact
                    title={v.victim}
                    description={v.description ?? ''}
                    source={v.group ?? 'DarkNyx'}
                  />
                </div>
              </article>
            ))}
          </div>

          {(groups.data?.groups?.length ?? 0) > 0 && (
            <section className="surface-card p-3">
              <h2 className="text-mini font-semibold text-heading">Group mirror coverage</h2>
              <p className="mt-1 text-micro text-muted">
                Aggregate mirror counts from public group-info responses — no onion addresses are mirrored.
              </p>
              <div className="mt-2 overflow-x-auto rounded-lg border border-line-1">
                <table className="w-full text-mini">
                  <thead className="bg-surface-200/60 text-micro text-muted">
                    <tr>
                      <th className="p-2 text-left">Group</th>
                      <th className="p-2 text-right">Victim hits (sample)</th>
                      <th className="p-2 text-right">Mirrors</th>
                      <th className="p-2 text-right">Up</th>
                      <th className="p-2 text-right">Chat</th>
                      <th className="p-2 text-right">Admin</th>
                      <th className="p-2 text-right">File share</th>
                    </tr>
                  </thead>
                  <tbody>
                    {groups.data!.groups.map((g) => (
                      <tr key={g.group} className="border-t border-line-1">
                        <td className="p-2 font-mono text-rose-600 dark:text-rose-300">{g.group}</td>
                        <td className="p-2 text-right font-mono">{g.victimHits}</td>
                        <td className="p-2 text-right font-mono">{g.mirrors.total}</td>
                        <td className="p-2 text-right font-mono">{g.mirrors.available}</td>
                        <td className="p-2 text-right font-mono">{g.mirrors.chat}</td>
                        <td className="p-2 text-right font-mono">{g.mirrors.adminPanel}</td>
                        <td className="p-2 text-right font-mono">{g.mirrors.fileShare}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}
        </div>
      )}

      {active === 'telegram' && (
        <div className="grid gap-3 lg:grid-cols-3">
          <section className="surface-card p-3 lg:col-span-1">
            <h2 className="text-mini font-semibold text-heading">Channels (last {telegram.data?.windowDays ?? 7}d)</h2>
            <ul className="mt-2 space-y-1.5">
              {(telegram.data?.channels ?? []).map((c) => (
                <li
                  key={c.channel}
                  className="flex items-center gap-2 rounded border border-line-1 px-2 py-1.5 text-mini"
                >
                  <Activity size={11} className="text-muted" />
                  <External href={`https://t.me/${encodeURIComponent(c.channel)}`} className="font-mono">
                    @{c.channel}
                  </External>
                  <span className="ml-auto text-micro text-muted">{c.postsInWindow} posts</span>
                </li>
              ))}
            </ul>
            <External href={`${sourceUrl}${tabPath('telegram')}`} className="mt-3 text-mini">
              all posts upstream
            </External>
          </section>
          <section className="surface-card p-3 lg:col-span-2">
            <h2 className="text-mini font-semibold text-heading">Recent public posts (sample)</h2>
            <ul className="mt-2 space-y-2">
              {(telegram.data?.posts ?? []).map((p, i) => (
                <li key={`${p.url}-${i}`} className="rounded border border-line-1 px-2 py-2">
                  <div className="flex flex-wrap items-center gap-2 text-micro text-muted">
                    {p.channel && <span className="font-mono text-sky-600 dark:text-sky-300">@{p.channel}</span>}
                    {p.postedAt && <span>{relativeAgo(p.postedAt)}</span>}
                    {p.url && <External href={p.url}>post</External>}
                    <span className="ml-auto">
                      <PostAnalysisButton
                        compact
                        title={p.channel ? `@${p.channel} post` : 'Telegram post'}
                        description={p.snippet ?? ''}
                        source="DarkNyx Telegram"
                      />
                    </span>
                  </div>
                  {p.snippet && <p className="mt-1 line-clamp-3 text-mini leading-relaxed text-body">{p.snippet}</p>}
                  {(p.indicators.length > 0 ||
                    p.hashtags.length > 0 ||
                    p.linkHosts.length > 0 ||
                    p.attachments.length > 0) && (
                    <div className="mt-1 flex flex-wrap gap-1">
                      {[
                        ...p.indicators,
                        ...p.hashtags,
                        ...p.linkHosts,
                        ...p.attachments.map((a) => `${a.kind}:${a.count}`),
                      ]
                        .slice(0, 10)
                        .map((tag) => (
                          <span
                            key={tag}
                            className="rounded border border-line-1 px-1.5 py-0.5 font-mono text-micro text-muted"
                          >
                            {tag}
                          </span>
                        ))}
                    </div>
                  )}
                </li>
              ))}
            </ul>
          </section>
        </div>
      )}

      {active === 'marketplace' && (
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-mini font-semibold text-heading">Price signals by market & currency (sample)</h2>
            <External href={`${sourceUrl}${tabPath('marketplace')}`} className="text-mini">
              full trends upstream
            </External>
          </div>
          <div className="overflow-x-auto rounded-lg border border-line-1">
            <table className="w-full text-mini">
              <thead className="bg-surface-200/60 text-micro text-muted">
                <tr>
                  <th className="p-2 text-left">Market (.onion)</th>
                  <th className="p-2 text-left">Currency</th>
                  <th className="p-2 text-right">Listings</th>
                  <th className="p-2 text-right">Avg</th>
                  <th className="p-2 text-right">Min</th>
                  <th className="p-2 text-right">Max</th>
                </tr>
              </thead>
              <tbody>
                {(marketplace.data?.trends ?? []).map((t, i) => (
                  <tr key={`${t.domain}-${t.currency}-${i}`} className="border-t border-line-1">
                    <td className="max-w-[280px] truncate p-2 font-mono text-micro" title={t.domain}>
                      {t.domain}
                    </td>
                    <td className="p-2 font-mono">{t.currency}</td>
                    <td className="p-2 text-right font-mono">{t.count}</td>
                    <td className="p-2 text-right font-mono">{t.avgPrice?.toFixed(2) ?? '—'}</td>
                    <td className="p-2 text-right font-mono">{t.minPrice?.toFixed(2) ?? '—'}</td>
                    <td className="p-2 text-right font-mono">{t.maxPrice?.toFixed(2) ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="grid gap-2 md:grid-cols-2">
            {(marketplace.data?.history ?? []).map((h, i) => (
              <div key={i} className="surface-card p-3">
                <p className="text-mini font-semibold text-heading">
                  {h.category} · {h.currency}
                </p>
                <Sparkline points={h.points} field="pages" />
                <p className="text-micro text-muted">pages per day · {h.points.length} day sample</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {active === 'directory' && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative min-w-[240px] flex-1">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" />
              <input
                value={q}
                onChange={(e) => setQ(e.target.value)}
                placeholder="Filter sampled onion addresses…"
                aria-label="Filter onion directory"
                className="w-full rounded-lg border border-line-1 bg-surface-100 py-1.5 pl-8 pr-3 font-mono text-mini text-fg placeholder:text-muted focus:border-sky-500 focus:outline-none"
              />
            </div>
            <External href={`${sourceUrl}${tabPath('directory')}`} className="text-mini">
              full directory upstream
            </External>
          </div>
          <p className="text-mini text-muted">
            {(onions.data?.total ?? 0).toLocaleString()} addresses upstream · {onionRows.length} sampled. Addresses are
            text for copying into Tor Browser — never links here.
          </p>
          <div className="flex flex-wrap gap-4 text-micro text-muted">
            {Object.entries(onions.data?.facets ?? {}).map(([key, items]) => (
              <div key={key}>
                <span className="font-mono uppercase text-heading">{key}</span>{' '}
                {items
                  .slice(0, 6)
                  .map((f) => `${f.key}: ${f.count}`)
                  .join(' · ')}
              </div>
            ))}
          </div>
          <div className="overflow-x-auto rounded-lg border border-line-1">
            <table className="w-full text-mini">
              <thead className="bg-surface-200/60 text-micro text-muted">
                <tr>
                  <th className="p-2 text-left">Address (text)</th>
                  <th className="p-2 text-left">Type</th>
                  <th className="p-2 text-left">Label</th>
                  <th className="p-2 text-left">Status</th>
                  <th className="p-2 text-right">Pages</th>
                  <th className="p-2 text-left">Last seen</th>
                </tr>
              </thead>
              <tbody>
                {onionRows.map((o) => (
                  <tr key={o.host} className="border-t border-line-1">
                    <td className="max-w-[340px] truncate p-2 font-mono text-micro" title={o.title ?? o.host}>
                      {o.host}
                    </td>
                    <td className="p-2 text-micro">{o.type}</td>
                    <td className="p-2">
                      <LabelChip label={o.label} severity={o.severity} />
                    </td>
                    <td className="p-2 text-micro text-muted">{o.isUp ? 'up' : 'down'}</td>
                    <td className="p-2 text-right font-mono">{o.pageCount}</td>
                    <td className="p-2 text-micro text-muted">{o.lastSeenAt ? relativeAgo(o.lastSeenAt) : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {active === 'tools' && (
        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
          {TOOLS.map((t) => {
            const live = Boolean(data?.toolsStatus?.[t.id]);
            return (
              <article key={t.id} className="surface-card flex gap-2 p-3">
                <t.icon size={14} className="mt-0.5 shrink-0 text-muted" />
                <div className="min-w-0">
                  <External href={`${sourceUrl}${tabPath('tools')}`} className="font-semibold text-heading">
                    {t.label}
                  </External>
                  <p className="mt-1 text-mini leading-relaxed text-body">{t.desc}</p>
                  <p className="mt-1 text-micro text-muted">{live ? 'upstream status: live' : 'status not reported'}</p>
                </div>
              </article>
            );
          })}
          <p className="surface-card p-3 text-mini text-muted sm:col-span-2 lg:col-span-3">
            Checkers run on the upstream site with your input; this replica does not relay data to them. Open the
            upstream tool tab to use them.
          </p>
        </div>
      )}

      {active === 'crypto' && (
        <div className="surface-card max-w-3xl space-y-3 p-4">
          <h2 className="text-base font-semibold text-heading">Crypto address check</h2>
          <p className="text-mini leading-relaxed text-body">
            The upstream checker screens a Bitcoin, Litecoin, Dash, Ethereum, Tron or Polygon address against OFAC, EU
            and UK sanctions lists in real time, and adds wallet-cluster or risk data only where its own dark-web crawl
            already found the address. A result is a signal, not proof. This replica does not perform live sanctions
            lookups.
          </p>
          <div className="flex flex-wrap gap-1.5">
            {['Bitcoin', 'Litecoin', 'Dash', 'Ethereum', 'Tron', 'Polygon'].map((chain) => (
              <span key={chain} className="rounded-full border border-line-1 px-2.5 py-1 text-mini text-muted">
                {chain}
              </span>
            ))}
          </div>
          <External href={`${sourceUrl}${tabPath('crypto')}`} className="text-mini">
            run the check upstream
          </External>
        </div>
      )}

      {active === 'safety' && (
        <div className="max-w-3xl space-y-3">
          <section className="surface-card p-4">
            <h2 className="text-base font-semibold text-heading">The 30-second test</h2>
            <ol className="mt-2 list-decimal space-y-1.5 pl-5 text-mini leading-relaxed text-body">
              <li>Pause before acting — urgency is the most common manipulation signal.</li>
              <li>Check who actually sent it: the display name, the full address, and the link's real host.</li>
              <li>Verify through a channel you already trust, not a contact detail supplied in the message.</li>
              <li>Never pay an upfront fee to receive a grant, refund, job or delivery.</li>
            </ol>
          </section>
          <section className="surface-card p-4">
            <h2 className="text-base font-semibold text-heading">Scam shapes worth recognising</h2>
            <ul className="mt-2 list-disc space-y-1.5 pl-5 text-mini leading-relaxed text-body">
              <li>A grant or loan that needs a fee first.</li>
              <li>A delivery notice asking for a small "customs" payment.</li>
              <li>A bank-account-locked warning with a phone number to call.</li>
              <li>A job that makes you pay for equipment or reship goods.</li>
              <li>A "Hi Mum" message from a new number, or a virus alarm with a support number.</li>
            </ul>
          </section>
          <section className="surface-card p-4">
            <h2 className="text-base font-semibold text-heading">If you already clicked or paid</h2>
            <p className="mt-2 text-mini leading-relaxed text-body">
              Stop further payments, change the affected credentials from a clean device, enable two-factor
              authentication, and report the incident to your bank or platform. Keep the message and any transaction
              references.
            </p>
          </section>
          <section className="surface-card p-4">
            <h2 className="text-base font-semibold text-heading">Dark-web safety</h2>
            <ul className="mt-2 list-disc space-y-1.5 pl-5 text-mini leading-relaxed text-body">
              {SAFETY.map((s) => (
                <li key={s}>{s}</li>
              ))}
            </ul>
          </section>
          <section className="surface-card p-4">
            <h2 className="text-base font-semibold text-heading">What the automatic labels mean</h2>
            <ul className="mt-2 space-y-1.5 text-mini leading-relaxed text-body">
              <li>
                <strong>Verified:</strong> a site that looks legitimate or whose owner proved control — still not a
                guarantee.
              </li>
              <li>
                <strong>Unrated:</strong> no clear signal either way.
              </li>
              <li>
                <strong>Suspicious:</strong> traits associated with scams or clones were observed.
              </li>
              <li>
                <strong>Dangerous:</strong> content associated with leaks, fraud or malware was observed.
              </li>
            </ul>
            <p className="mt-2 text-micro text-muted">
              These are original operational notes, not upstream prose. Read the operator's full guide and terms before
              relying on any result.
            </p>
            <External href={`${sourceUrl}${tabPath('safety')}`} className="mt-2 text-mini">
              full safety guide upstream
            </External>
          </section>
        </div>
      )}

      {active === 'pro' && (
        <div className="max-w-3xl space-y-3">
          <section className="surface-card p-4">
            <h2 className="text-base font-semibold text-heading">Alerts & API (upstream Pro)</h2>
            <p className="mt-2 text-mini leading-relaxed text-body">
              The operator's paid tier adds watches that notify you when something new appears, deeper investigation
              over the indexed corpus, and API access for your own systems. The free site — and this replica — stay
              read-only and keyless.
            </p>
            <External href={`${sourceUrl}/pro/`} className="mt-2 text-mini">
              see plans and request access upstream
            </External>
          </section>
          <div className="grid gap-2 md:grid-cols-3">
            {[
              {
                title: 'Get alerted',
                text: 'Watches for brand names, domains, people, identifiers and public chatter, delivered by webhook or email.',
              },
              {
                title: 'Investigate',
                text: 'Pivot over everything the crawler has indexed — pages, entities, relationships and attached sources.',
              },
              {
                title: 'Build on it',
                text: "Feed results into your own systems through the operator's documented API.",
              },
            ].map((c) => (
              <article key={c.title} className="surface-card p-3">
                <h3 className="text-mini font-semibold text-heading">{c.title}</h3>
                <p className="mt-1 text-mini leading-relaxed text-body">{c.text}</p>
              </article>
            ))}
          </div>
          <p className="text-micro text-muted">
            Summaries are original; feature details and pricing live on the upstream Pro page.
          </p>
        </div>
      )}

      {data && (
        <p className="flex items-start gap-1.5 border-t border-line-1 pt-3 text-micro text-muted">
          <ShieldAlert size={11} className="mt-0.5 shrink-0" /> {data.note}
        </p>
      )}
    </div>
  );
}
