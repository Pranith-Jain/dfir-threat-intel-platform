/**
 * Ransomware Hub — one SOCRadar-style surface over the platform's
 * ransomware / breach corpora. The ten primary tabs are backed by a single
 * consolidated GET API (`/api/v1/ransomware-intel/*`) which composes the
 * existing static manifests without any inline upstream fetch. The five
 * legacy tool tabs stay mounted behind the same tab bar so existing
 * `?tab=report&group=…` deep links keep working.
 */
import { Suspense, lazy, useCallback, useEffect, useMemo, useState, type JSX, type ReactNode } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  Building2,
  Crosshair,
  Download,
  ExternalLink,
  Fingerprint,
  Globe2,
  RefreshCw,
  Search,
  ShieldAlert,
  Skull,
  Target,
  Users,
  X,
} from 'lucide-react';
import { DataPageLayout } from '../../components/DataPageLayout';
import { SourceKindBadge } from '../../components/DataProvenance';
import { ClusterTabs, RANSOMWARE_TABS } from '../../components/threatintel/ClusterTabs';
import { TabLoader } from '../../components/ui/TabLoader';
import { DataTable, type DataTableColumn } from '../../components/ui/DataTable';
import { AiSummaryCard } from '../../components/intel/AiSummaryCard';
import { PostAnalysisButton } from '../../components/threatintel/PostAnalysisButton';
import { SocKpi, SocPanel, SocSection } from '../../components/threatintel/soc/SocShell';
import { SocBar, SocDonut, type BarItem, type DonutSlice } from '../../components/threatintel/soc/SocCharts';
import { CHART_DAILY, CHART_RANK, CHART_SECTOR } from '../../components/threatintel/soc/tone';
import { dayKey as dayKeyFor, downloadCsv, formatNumber, timeAgo } from '../../components/threatintel/soc/utils';
import { useDataFetch } from '../../hooks/useDataFetch';
import { useHubTab } from '../../hooks/useHubTab';
import { fetchJson } from '../../lib/fetch-helpers';
import { sanitizeUrl } from '../../lib/sanitize-url';

const RansomReport = lazy(() => import('./RansomReport'));
const RansomwareActivity = lazy(() => import('./RansomwareActivity'));
const RansomwareMap = lazy(() => import('./RansomwareMap'));
const Ransomwhere = lazy(() => import('./Ransomwhere'));
const RansomwareRecovery = lazy(() => import('./RansomwareRecovery'));

type PrimaryTab =
  'overview' | 'victims' | 'groups' | 'countries' | 'industries' | 'ttps' | 'iocs' | 'breaches' | 'sources' | 'search';
type LegacyTab = 'report' | 'activity' | 'map' | 'ransomwhere' | 'recovery';
type TabId = PrimaryTab | LegacyTab;

interface TabDef {
  id: TabId;
  label: string;
  desc: string;
}

const TABS: TabDef[] = [
  { id: 'overview', label: 'OVERVIEW', desc: 'Cross-source KPIs, trends and the latest victim claims' },
  { id: 'victims', label: 'VICTIMS', desc: 'Unified victim feed — live claims, BreachHouse and RansomScope' },
  { id: 'groups', label: 'GROUPS', desc: 'Merged ransomware group directory with per-group source detail' },
  { id: 'countries', label: 'COUNTRIES', desc: 'Victim geography merged across BreachHouse and Breach Watch' },
  { id: 'industries', label: 'INDUSTRIES', desc: 'Targeted sectors and their share of the corpus' },
  { id: 'ttps', label: 'TTPs', desc: 'MITRE techniques, detection rules and related CVEs' },
  { id: 'iocs', label: 'IOCs', desc: 'ThreatFox indicators from the public STIX bundle' },
  { id: 'breaches', label: 'BREACHES', desc: 'Unified breach, lead and stealer-log ledger' },
  { id: 'sources', label: 'SOURCES', desc: 'Source coverage, licences and redistribution policy' },
  { id: 'search', label: 'SEARCH', desc: 'Cross-entity search over every merged corpus' },
  { id: 'report', label: 'RANSOM REPORT', desc: 'Legacy group and victim reporting tools' },
  { id: 'activity', label: 'ACTIVITY', desc: 'Legacy ransomware activity feed' },
  { id: 'map', label: 'MAP', desc: 'Legacy geographic victim map' },
  { id: 'ransomwhere', label: 'RANSOMWHERE', desc: 'Legacy payment tracking' },
  { id: 'recovery', label: 'RECOVERY', desc: 'Family identification, decryptors and payment legality' },
];

const PRIMARY_TABS = TABS.slice(0, 10);
const LEGACY_TABS = TABS.slice(10);

/* ─── API response shapes (mirrors worker/lib/ransomware-intel.ts) ──── */

interface LiveCount {
  group: string;
  count: number;
}
interface LiveSector {
  sector: string;
  count: number;
  pct: number;
}
interface LiveTrend {
  date: string;
  count: number;
}
interface RecentVictim {
  victim: string;
  group: string;
  discovered: string;
  description?: string;
  source_url: string;
  screen_url?: string;
  sector?: string;
  origin: string;
  country?: string;
}
interface BreachRow {
  slug: string;
  title: string;
  group: string;
  discovered: string;
  category: string;
  severity: string;
  country: string | null;
  sizeBytes: number;
}

interface IntelOverview {
  generatedAt: string;
  windowDays: number;
  counts: Record<string, number>;
  live: {
    available: boolean;
    generatedAt: string | null;
    source: string | null;
    windowDays: number;
    count: number;
    groups: LiveCount[];
    sectors: LiveSector[];
    countries: Array<{ country: string; count: number }>;
    trend: LiveTrend[];
  };
  topGroups: Array<{
    group: string;
    count: number;
    slug: string | null;
    victimsTotal: number;
    online: boolean | null;
    lastSeen: string | null;
  }>;
  topSectors: LiveSector[];
  topIndustries: Array<{ slug: string; name: string; victims: number; url: string; liveClaims: number }>;
  topCountries: Array<{
    code: string;
    name: string;
    ransomware: number;
    breaches: number;
    leads: number;
    total: number;
    breachWatch: number;
  }>;
  trend: LiveTrend[];
  breachTrend: LiveTrend[];
  recentVictims: RecentVictim[];
  recentBreaches: BreachRow[];
}

interface IntelVictim {
  id: string;
  victim: string;
  group: string | null;
  discovered: string | null;
  sector: string | null;
  country: string | null;
  origin: 'live' | 'breachhouse' | 'ransomscope';
  sourceUrl: string | null;
  screenUrl?: string | null;
  description?: string | null;
  leakStatus?: string | null;
}
interface VictimResponse {
  total: number;
  returned: number;
  counts: Record<string, number>;
  victims: IntelVictim[];
}

interface IntelGroup {
  slug: string;
  name: string;
  victims7d: number;
  victimsTotal: number;
  lastSeen: string | null;
  origins: string[];
  online: boolean | null;
  mirrors: number;
  upMirrors: number;
  hasProfile: boolean;
  blurb: string;
  sources: string[];
  breachHouseTargets: number | null;
  breachHouseRecent: string | null;
  breachHouseUrl: string | null;
  breachWatchCount: number | null;
  ransomScopeUrl: string | null;
  liveClaims: number;
}
interface GroupResponse {
  total: number;
  returned: number;
  counts: Record<string, number>;
  groups: IntelGroup[];
}
interface GroupDetail {
  group: IntelGroup;
  directory: { description?: string; capabilities?: string[] } | null;
  breachhouse: { url: string | null; targets: number | null; recent: string | null };
  breachWatch: { count: number; topCategory: string | null } | null;
  ransomscope: { name: string; aliases: string[]; description: string; url: string } | null;
  liveVictims: RecentVictim[];
}

interface IntelCountry {
  code: string;
  name: string;
  ransomware: number;
  breaches: number;
  leads: number;
  total: number;
  breachWatch: number;
  url: string | null;
}
interface CountryResponse {
  total: number;
  returned: number;
  breachWatchTotal: number;
  countries: IntelCountry[];
}

interface IntelIndustry {
  slug: string;
  name: string;
  victims: number;
  sharePct: number;
  liveClaims: number;
  url: string | null;
}
interface IndustryResponse {
  total: number;
  returned: number;
  bhTotalVictims: number;
  liveTotal: number;
  sectors: IntelIndustry[];
}

interface RscTechnique {
  id: string;
  techniqueId: string;
  name: string;
  tactic: string | null;
  description: string;
  usedBy: string[];
  url: string;
}
interface RscDetection {
  id: string;
  name: string;
  ruleType: string;
  labels: string[];
  logic: string;
  confidence: number | null;
  groupName: string | null;
  url: string;
}
interface RscCve {
  id: string;
  cveId: string;
  description: string;
  vendor: string | null;
  product: string | null;
  url: string;
}
interface TtpResponse {
  totals: Record<string, number>;
  tactics: Array<{ tactic: string; techniques: number }>;
  ruleTypes: Array<{ ruleType: string; count: number }>;
  techniqueTotal: number;
  techniques: RscTechnique[];
  detectionTotal: number;
  detections: RscDetection[];
  cveTotal: number;
  cves: RscCve[];
}

interface RscIoc {
  id: string;
  type: string;
  value: string;
  pattern: string;
  firstSeen: string | null;
  confidence: number | null;
  groupName: string | null;
  url: string;
}
interface IocResponse {
  total: number;
  returned: number;
  corpus: number;
  declaredCount: number;
  types: Array<{ type: string; count: number }>;
  iocs: RscIoc[];
}

interface IntelBreach {
  id: string;
  source: string;
  kind: string;
  title: string;
  group: string | null;
  discovered: string | null;
  category: string | null;
  severity: string | null;
  country: string | null;
  sizeBytes: number | null;
  leakStatus: string | null;
  sector: string | null;
  url: string | null;
  detailUrl: string | null;
}
interface BreachResponse {
  total: number;
  returned: number;
  counts: Record<string, number>;
  categories: string[];
  breaches: IntelBreach[];
}

interface IntelSource {
  id: string;
  name: string;
  site: string | null;
  license: string | null;
  description: string;
  syncedAt: string | null;
  counts: Array<{ label: string; value: number }>;
  links: Array<{ label: string; url: string }>;
  policy?: Array<{ source: string; status: string; redistribution: string }>;
  notes?: string[];
}
interface SourceResponse {
  sources: IntelSource[];
  generatedAt: string;
}

interface SearchResponse {
  q: string;
  counts: Record<string, number>;
  groups: IntelGroup[];
  victims: IntelVictim[];
  breaches: IntelBreach[];
  iocs: RscIoc[];
  techniques: RscTechnique[];
  countries: IntelCountry[];
  industries: IntelIndustry[];
}

/* ─── Shared building blocks ───────────────────────────────────────── */

/** A refresh token is part of the URL so a remounted tab misses the in-memory
 *  cache and actually re-fetches instead of replaying the previous snapshot. */
function intelUrl(path: string, refreshKey: number): string {
  return `/api/v1/ransomware-intel${path}${path.includes('?') ? '&' : '?'}refresh=${refreshKey}`;
}

function SmartLink({
  href,
  children,
  className,
}: {
  href: string | null | undefined;
  children?: ReactNode;
  className?: string;
}): JSX.Element | null {
  const value = href?.startsWith('/') && !href.startsWith('//') ? href : sanitizeUrl(href);
  if (!value) return null;
  const cls = className ?? 'text-brand-600 dark:text-brand-400 hover:underline';
  if (value.startsWith('/'))
    return (
      <Link to={value} className={cls}>
        {children ?? value}
      </Link>
    );
  return (
    <a href={value} target="_blank" rel="noreferrer" className={cls}>
      {children ?? value}
    </a>
  );
}

function TabStrip<T extends string>({
  tabs,
  active,
  onChange,
  label,
}: {
  tabs: ReadonlyArray<{ id: T; label: string }>;
  active: T;
  onChange: (id: T) => void;
  label: string;
}): JSX.Element {
  return (
    <nav role="tablist" aria-label={label} className="flex flex-wrap gap-1 border-b border-line-1">
      {tabs.map((t) => (
        <button
          key={t.id}
          type="button"
          role="tab"
          aria-selected={active === t.id}
          onClick={() => onChange(t.id)}
          className={`border-b-2 px-3 py-2 font-mono text-tool font-semibold transition-colors ${
            active === t.id
              ? 'border-brand-600 text-brand-600 dark:border-brand-400 dark:text-brand-400'
              : 'border-transparent text-muted hover:text-heading'
          }`}
        >
          {t.label}
        </button>
      ))}
    </nav>
  );
}

function QueryState({
  loading,
  error,
  onRetry,
}: {
  loading: boolean;
  error: string | null;
  onRetry: () => void;
}): JSX.Element {
  if (loading) {
    return <p className="py-10 text-center font-mono text-sm text-muted">Loading ransomware intelligence…</p>;
  }
  return (
    <div className="surface-card p-6 text-center" role="alert">
      <p className="text-sm text-heading">Could not load this view.</p>
      {error && <p className="mt-1 font-mono text-mini text-muted">{error}</p>}
      <button
        type="button"
        onClick={onRetry}
        className="mt-3 inline-flex items-center gap-1.5 rounded-lg border border-line-1 bg-surface-100 px-3 py-1.5 font-mono text-mini text-body hover:text-heading"
      >
        <RefreshCw size={12} /> Retry
      </button>
    </div>
  );
}

const inputCls =
  'w-full rounded-lg border border-line-1 bg-input-200 px-2.5 py-1.5 text-mini text-body placeholder:text-muted focus:border-brand-600 focus:outline-none';
const buttonCls =
  'rounded-lg border border-line-1 bg-surface-100 px-2.5 py-1.5 font-mono text-mini text-body transition-colors hover:text-heading disabled:opacity-50';

function Field({
  label,
  value,
  onChange,
  placeholder,
  type = 'text',
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
  type?: string;
}): JSX.Element {
  return (
    <label className="flex min-w-[9rem] flex-1 flex-col gap-1">
      <span className="font-mono text-mini uppercase tracking-wider text-muted">{label}</span>
      <input
        type={type}
        value={value}
        placeholder={placeholder}
        onChange={(e) => onChange(e.target.value)}
        className={inputCls}
      />
    </label>
  );
}

function SelectField({
  label,
  value,
  onChange,
  options,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  options: Array<{ value: string; label: string }>;
}): JSX.Element {
  return (
    <label className="flex min-w-[9rem] flex-1 flex-col gap-1">
      <span className="font-mono text-mini uppercase tracking-wider text-muted">{label}</span>
      <select value={value} onChange={(e) => onChange(e.target.value)} className={inputCls}>
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </label>
  );
}

function MutedCell({ children }: { children: ReactNode }): JSX.Element {
  return <span className="text-mini text-muted">{children || '—'}</span>;
}

/** Count maps from the API are open-ended; a missing key renders as 0. */
function fmt(value: number | undefined): string {
  return formatNumber(value ?? 0);
}

/**
 * Leak-site screenshot thumbnail with a zoom lightbox.
 *
 * The URL is attacker-influenced, so it goes through `sanitizeUrl` before it
 * ever reaches an `src`. Screenshots are clearnet-rehosted PNGs captured by
 * the upstream tracker's Tor backend - the browser never touches the .onion -
 * and the content is untrusted (actor branding, malicious links baked into
 * the image). `no-referrer` keeps our origin out of the upstream request and
 * a load failure degrades to the same dash as "no screenshot".
 */
function VictimProof({
  victim,
  group,
  url,
}: {
  victim: string;
  group: string | null;
  url: string | null | undefined;
}): JSX.Element {
  const src = sanitizeUrl(url);
  const [broken, setBroken] = useState(false);
  const [open, setOpen] = useState(false);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent): void => {
      if (e.key === 'Escape') setOpen(false);
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [open]);

  if (!src || broken) return <MutedCell>—</MutedCell>;
  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        className="group relative block h-10 w-16 overflow-hidden rounded border border-line-1 bg-surface-200 transition-colors hover:border-brand-500/60"
        title="Click to view the full leak-site screenshot"
        aria-label={`View leak-site screenshot for ${victim}`}
      >
        <img
          src={src}
          alt=""
          loading="lazy"
          decoding="async"
          referrerPolicy="no-referrer"
          className="h-full w-full object-cover object-left-top opacity-90 transition-opacity group-hover:opacity-100"
          onError={() => setBroken(true)}
        />
        <span className="absolute bottom-0.5 right-0.5 rounded bg-surface-100/70 px-1 font-mono text-micro text-muted opacity-0 transition-opacity group-hover:opacity-100">
          zoom
        </span>
      </button>
      {open && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-surface-100/80 p-4 backdrop-blur-sm"
          role="dialog"
          aria-modal="true"
          aria-label={`Leak-site screenshot for ${victim}`}
        >
          <button
            type="button"
            className="absolute inset-0 cursor-zoom-out"
            aria-label="Close screenshot"
            onClick={() => setOpen(false)}
          />
          <div className="relative flex max-h-[90vh] w-full max-w-5xl flex-col gap-2">
            <div className="flex items-baseline justify-between gap-2">
              <div className="flex items-baseline gap-2 font-display font-semibold text-heading">
                {victim}
                {group && (
                  <span className="rounded border border-rose-500/40 bg-rose-500/10 px-1.5 py-0.5 font-mono text-micro uppercase tracking-wider text-rose-700 dark:text-rose-300">
                    {group}
                  </span>
                )}
              </div>
              <button
                type="button"
                onClick={() => setOpen(false)}
                className="inline-flex items-center gap-1 font-mono text-sm text-muted hover:text-heading"
                aria-label="Close"
              >
                <X size={14} /> close (esc)
              </button>
            </div>
            <img
              src={src}
              alt={`Leak-site screenshot of ${victim}`}
              className="max-h-[80vh] w-full rounded border border-line-1 bg-surface-200 object-contain"
              referrerPolicy="no-referrer"
            />
            <p className="text-center font-mono text-micro text-muted">
              Clearnet-rehosted screenshot of the .onion leak post. Treat as untrusted content.
            </p>
          </div>
        </div>
      )}
    </>
  );
}

/**
 * Per-tab AI summary. `autoFetch` stays false so opening a tab never spends
 * an LLM call - the analyst clicks Generate. The card renders nothing when a
 * tab has no rows to summarise.
 */
function TabAi({
  surface,
  items,
  dayKey,
}: {
  surface: string;
  items: Array<{ title: string; body?: string; source?: string }>;
  dayKey?: string;
}): JSX.Element | null {
  if (items.length === 0) return null;
  return (
    <AiSummaryCard
      surface={`Ransomware Hub · ${surface}`}
      items={items.slice(0, 40)}
      requireAdmin={false}
      autoFetch={false}
      dayKey={dayKey}
    />
  );
}

/* ─── Overview ─────────────────────────────────────────────────────── */

function OverviewTab({
  windowDays,
  refreshKey,
  onGroup,
  onTab,
}: {
  windowDays: number;
  refreshKey: number;
  onGroup: (group: string) => void;
  onTab: (tab: TabId) => void;
}): JSX.Element {
  const { data, loading, error, refetch } = useDataFetch<IntelOverview>({
    url: intelUrl(`/?days=${windowDays}`, refreshKey),
  });
  if (!data) return <QueryState loading={loading} error={error} onRetry={refetch} />;

  const c = data.counts;
  const groupBars: BarItem[] = data.topGroups.map((g, i) => ({
    label: g.group,
    value: g.count,
    hint: g.online === true ? 'online' : undefined,
    color: CHART_RANK[Math.min(i, CHART_RANK.length - 1)],
  }));
  const countryBars: BarItem[] = data.topCountries.map((c2, i) => ({
    label: c2.name,
    value: c2.total,
    hint: c2.code,
    color: CHART_RANK[Math.min(i, CHART_RANK.length - 1)],
  }));
  const sectorSlices: DonutSlice[] = data.topSectors
    .filter((s) => s.count > 0)
    .map((s, i) => ({
      label: s.sector,
      value: s.count,
      color: CHART_SECTOR[s.sector] ?? CHART_RANK[i % CHART_RANK.length],
    }));
  const trendBars: BarItem[] = data.trend.map((t) => ({ label: t.date.slice(5), value: t.count, color: CHART_DAILY }));
  const breachBars: BarItem[] = data.breachTrend.map((t) => ({ label: t.date.slice(5), value: t.count }));

  const victimColumns: DataTableColumn<RecentVictim>[] = [
    {
      key: 'victim',
      header: 'Victim',
      render: (v) => <span className="text-body">{v.victim}</span>,
      sortValue: (v) => v.victim,
    },
    {
      key: 'proof',
      header: 'Proof',
      render: (v) => <VictimProof victim={v.victim} group={v.group} url={v.screen_url} />,
    },
    {
      key: 'group',
      header: 'Group',
      render: (v) => (
        <button
          type="button"
          onClick={() => onGroup(v.group)}
          className="text-mini text-brand-600 dark:text-brand-400 hover:underline"
        >
          {v.group || '—'}
        </button>
      ),
      sortValue: (v) => v.group,
    },
    { key: 'sector', header: 'Sector', render: (v) => <MutedCell>{v.sector}</MutedCell> },
    { key: 'country', header: 'Country', render: (v) => <MutedCell>{v.country}</MutedCell> },
    {
      key: 'discovered',
      header: 'Discovered',
      render: (v) => <MutedCell>{timeAgo(v.discovered)}</MutedCell>,
      sortValue: (v) => v.discovered,
    },
    {
      key: 'source',
      header: 'Source',
      render: (v) => (
        <SmartLink href={v.source_url} className="text-mini text-brand-600 dark:text-brand-400 hover:underline">
          Open
        </SmartLink>
      ),
    },
  ];
  const breachColumns: DataTableColumn<BreachRow>[] = [
    {
      key: 'title',
      header: 'Breach',
      render: (b) => <span className="text-body">{b.title}</span>,
      sortValue: (b) => b.title,
    },
    { key: 'group', header: 'Actor', render: (b) => <MutedCell>{b.group}</MutedCell> },
    { key: 'category', header: 'Category', render: (b) => <MutedCell>{b.category}</MutedCell> },
    { key: 'severity', header: 'Severity', render: (b) => <MutedCell>{b.severity}</MutedCell> },
    {
      key: 'discovered',
      header: 'Found',
      render: (b) => <MutedCell>{timeAgo(b.discovered)}</MutedCell>,
      sortValue: (b) => b.discovered,
    },
  ];
  const summaryItems = [
    ...data.recentVictims.map((v) => ({
      title: `${v.victim} — ${v.group}`,
      body: v.description ?? '',
      source: v.origin,
    })),
    ...data.recentBreaches.map((b) => ({ title: b.title, body: b.group || '', source: 'breach-watch' })),
  ];

  return (
    <div className="space-y-8">
      <SocSection
        title={`Cross-source overview · ${data.windowDays}D`}
        right={<span className="font-mono text-mini text-muted">generated {timeAgo(data.generatedAt)}</span>}
      >
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <SocKpi
            label="Victims (directory)"
            value={fmt(c.victims)}
            sub={`${fmt(c.victims7d)} in 7d`}
            severity="critical"
            icon={<Users size={15} />}
          />
          <SocKpi
            label="Live claims"
            value={fmt(c.liveVictims)}
            sub={data.live.available ? `via ${data.live.source}` : 'feed unavailable'}
            severity="high"
            icon={<Crosshair size={15} />}
          />
          <SocKpi
            label="Groups"
            value={fmt(c.groups)}
            sub={`${fmt(c.groupsOnline)} sites online`}
            severity="medium"
            icon={<Skull size={15} />}
          />
          <SocKpi
            label="Breaches"
            value={fmt(c.breaches)}
            sub={`${fmt(c.breachGroups)} actors`}
            severity="high"
            icon={<ShieldAlert size={15} />}
          />
          <SocKpi
            label="Countries"
            value={fmt(c.breachHouseCountries)}
            sub="in BreachHouse"
            icon={<Globe2 size={15} />}
          />
          <SocKpi
            label="Industries"
            value={fmt(c.breachHouseSectors)}
            sub={`${fmt(c.breachHouseVictims)} BH victims`}
            icon={<Building2 size={15} />}
          />
          <SocKpi
            label="Indicators"
            value={fmt(c.iocs)}
            sub={`${fmt(c.detections)} detections`}
            icon={<Fingerprint size={15} />}
          />
          <SocKpi
            label="Techniques / CVEs"
            value={`${fmt(c.techniques)} / ${fmt(c.cves)}`}
            sub={`${fmt(c.stixGroups)} STIX actors`}
            icon={<Target size={15} />}
          />
        </div>
      </SocSection>

      {summaryItems.length > 0 && (
        <AiSummaryCard
          surface="Ransomware Hub"
          items={summaryItems}
          requireAdmin={false}
          autoFetch={false}
          dayKey={dayKeyFor(data.live.generatedAt ?? data.generatedAt) ?? undefined}
        />
      )}

      <div className="grid gap-4 lg:grid-cols-2">
        <SocPanel>
          <SocSection title="Claims timeline">
            <SocBar
              items={trendBars}
              vertical
              height={180}
              defaultColor={CHART_DAILY}
              emptyText="No claims in this window."
            />
          </SocSection>
          <SocSection title="Breach discoveries">
            <SocBar items={breachBars} vertical height={150} emptyText="No breaches in this window." />
          </SocSection>
        </SocPanel>
        <SocPanel>
          <SocSection
            title="Most active groups"
            right={
              <button
                type="button"
                onClick={() => onTab('groups')}
                className="font-mono text-mini text-brand-600 dark:text-brand-400 hover:underline"
              >
                All groups →
              </button>
            }
          >
            <SocBar
              items={groupBars}
              emptyText="No live claims — showing the directory in the Groups tab."
              onItemClick={(item) => onGroup(item.label)}
            />
          </SocSection>
          <SocSection title="Targeted sectors">
            <SocDonut
              slices={sectorSlices}
              legend
              size={160}
              centerLabel={String(data.live.count)}
              centerSub="claims"
              emptyText="No sector data."
            />
          </SocSection>
        </SocPanel>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <SocPanel>
          <SocSection title="Top countries">
            <SocBar items={countryBars} emptyText="No country data." />
          </SocSection>
        </SocPanel>
        <SocPanel>
          <SocSection title="Top industries">
            <div className="space-y-2">
              {data.topIndustries.slice(0, 10).map((s) => (
                <div
                  key={s.slug}
                  className="flex items-center justify-between gap-3 border-b border-line-1 pb-1.5 last:border-0"
                >
                  <SmartLink href={s.url || null} className="text-mini text-body hover:text-heading">
                    {s.name}
                  </SmartLink>
                  <span className="font-mono text-mini text-muted">
                    {formatNumber(s.victims)} · {formatNumber(s.liveClaims)} live
                  </span>
                </div>
              ))}
              {data.topIndustries.length === 0 && <p className="text-mini text-muted italic">No industry data.</p>}
            </div>
          </SocSection>
        </SocPanel>
      </div>

      <SocSection
        title="Latest victim claims"
        right={
          <span className="inline-flex items-center gap-2">
            <SourceKindBadge kind="raw" />
            <button
              type="button"
              onClick={() => onTab('victims')}
              className="font-mono text-mini text-brand-600 dark:text-brand-400 hover:underline"
            >
              Full feed →
            </button>
          </span>
        }
      >
        <DataTable
          columns={victimColumns}
          rows={data.recentVictims}
          rowKey={(v, i) => `${v.victim}-${i}`}
          empty="No recent claims."
        />
      </SocSection>

      <SocSection title="Recent breaches">
        <DataTable
          columns={breachColumns}
          rows={data.recentBreaches}
          rowKey={(b) => b.slug}
          empty="No recent breaches."
        />
      </SocSection>
    </div>
  );
}

/* ─── Victims ──────────────────────────────────────────────────────── */

function VictimsTab({ windowDays, refreshKey }: { windowDays: number; refreshKey: number }): JSX.Element {
  const [q, setQ] = useState('');
  const [group, setGroup] = useState('');
  const [sector, setSector] = useState('');
  const [country, setCountry] = useState('');
  const [source, setSource] = useState('all');
  const [offset, setOffset] = useState(0);
  const limit = 100;
  const params = new URLSearchParams({ days: String(windowDays), limit: String(limit), offset: String(offset) });
  if (q) params.set('q', q);
  if (group) params.set('group', group);
  if (sector) params.set('sector', sector);
  if (country) params.set('country', country);
  if (source !== 'all') params.set('source', source);
  const { data, loading, error, refetch } = useDataFetch<VictimResponse>({
    url: intelUrl(`/victims?${params}`, refreshKey),
  });

  const columns: DataTableColumn<IntelVictim>[] = [
    {
      key: 'victim',
      header: 'Victim',
      render: (v) => <span className="text-body">{v.victim}</span>,
      sortValue: (v) => v.victim,
    },
    {
      key: 'proof',
      header: 'Proof',
      render: (v) => <VictimProof victim={v.victim} group={v.group} url={v.screenUrl} />,
    },
    { key: 'group', header: 'Group', render: (v) => <MutedCell>{v.group}</MutedCell>, sortValue: (v) => v.group ?? '' },
    { key: 'sector', header: 'Sector', render: (v) => <MutedCell>{v.sector}</MutedCell> },
    { key: 'country', header: 'Country', render: (v) => <MutedCell>{v.country}</MutedCell> },
    {
      key: 'origin',
      header: 'Source',
      render: (v) => <span className="font-mono text-mini text-brand-600 dark:text-brand-400">{v.origin}</span>,
    },
    {
      key: 'discovered',
      header: 'Discovered',
      render: (v) => <MutedCell>{timeAgo(v.discovered)}</MutedCell>,
      sortValue: (v) => v.discovered ?? '',
    },
    { key: 'link', header: 'Link', render: (v) => <SmartLink href={v.sourceUrl}>Open</SmartLink> },
  ];

  return (
    <div className="space-y-4">
      <SocPanel>
        <div className="flex flex-wrap items-end gap-3">
          <Field
            label="Search"
            value={q}
            onChange={(v) => {
              setQ(v);
              setOffset(0);
            }}
            placeholder="Victim, group, sector…"
          />
          <Field
            label="Group"
            value={group}
            onChange={(v) => {
              setGroup(v);
              setOffset(0);
            }}
            placeholder="Group name"
          />
          <Field
            label="Sector"
            value={sector}
            onChange={(v) => {
              setSector(v);
              setOffset(0);
            }}
            placeholder="Industry"
          />
          <Field
            label="Country"
            value={country}
            onChange={(v) => {
              setCountry(v);
              setOffset(0);
            }}
            placeholder="ISO code"
          />
          <SelectField
            label="Origin"
            value={source}
            onChange={(v) => {
              setSource(v);
              setOffset(0);
            }}
            options={[
              { value: 'all', label: 'All sources' },
              { value: 'live', label: 'Live claims' },
              { value: 'breachhouse', label: 'BreachHouse' },
              { value: 'ransomscope', label: 'RansomScope' },
            ]}
          />
        </div>
      </SocPanel>
      {!data ? (
        <QueryState loading={loading} error={error} onRetry={refetch} />
      ) : (
        <>
          <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-mini text-muted">
            <span>
              {formatNumber(data.total)} victims · {formatNumber(data.counts.live ?? 0)} live /{' '}
              {formatNumber(data.counts.breachhouse ?? 0)} BreachHouse / {formatNumber(data.counts.ransomscope ?? 0)}{' '}
              RansomScope
            </span>
            <span className="flex items-center gap-2">
              <button
                type="button"
                className={buttonCls}
                disabled={offset === 0}
                onClick={() => setOffset(Math.max(0, offset - limit))}
              >
                ← Prev
              </button>
              <span>page {Math.floor(offset / limit) + 1}</span>
              <button
                type="button"
                className={buttonCls}
                disabled={offset + limit >= data.total}
                onClick={() => setOffset(offset + limit)}
              >
                Next →
              </button>
            </span>
          </div>
          <TabAi
            surface="Victims"
            items={data.victims.map((v) => ({
              title: v.victim,
              body: [v.group, v.sector, v.country].filter(Boolean).join(' · '),
              source: v.origin,
            }))}
          />
          <DataTable
            columns={columns}
            rows={data.victims}
            rowKey={(v) => v.id}
            empty="No victims match these filters."
          />
        </>
      )}
    </div>
  );
}

/* ─── Groups ───────────────────────────────────────────────────────── */

function GroupsTab({ refreshKey }: { refreshKey: number }): JSX.Element {
  const [searchParams, setSearchParams] = useSearchParams();
  const [q, setQ] = useState(searchParams.get('group') ?? '');
  const [status, setStatus] = useState('all');
  const [activeWeek, setActiveWeek] = useState(false);
  const [hasProfile, setHasProfile] = useState(false);
  const [source, setSource] = useState('all');
  const [sort, setSort] = useState('recent');
  const [selected, setSelected] = useState<string | null>(null);
  const params = new URLSearchParams({ sort, limit: '200' });
  if (q) params.set('q', q);
  if (status !== 'all') params.set('status', status);
  if (activeWeek) params.set('active_week', 'true');
  if (hasProfile) params.set('has_profile', 'true');
  if (source !== 'all') params.set('source', source);
  const { data, loading, error, refetch } = useDataFetch<GroupResponse>({
    url: intelUrl(`/groups?${params}`, refreshKey),
  });
  const detail = useDataFetch<GroupDetail>({
    url: selected ? intelUrl(`/groups/${encodeURIComponent(selected)}`, refreshKey) : null,
  });
  const openReport = useCallback(
    (slug: string) => {
      setSearchParams((prev) => {
        const next = new URLSearchParams(prev);
        next.set('tab', 'report');
        next.set('group', slug);
        return next;
      });
    },
    [setSearchParams]
  );

  const columns: DataTableColumn<IntelGroup>[] = [
    {
      key: 'name',
      header: 'Group',
      render: (g) => <span className="text-body">{g.name}</span>,
      sortValue: (g) => g.name,
    },
    {
      key: 'status',
      header: 'Status',
      render: (g) => (
        <span
          className={`font-mono text-mini ${g.online === true ? 'text-emerald-600 dark:text-emerald-400' : g.online === false ? 'text-rose-600 dark:text-rose-400' : 'text-muted'}`}
        >
          {g.online === true ? 'ONLINE' : g.online === false ? 'OFFLINE' : 'UNKNOWN'}
        </span>
      ),
      sortValue: (g) => (g.online === true ? 2 : g.online === false ? 1 : 0),
    },
    {
      key: 'victims7d',
      header: '7d',
      render: (g) => <span className="font-mono text-mini text-body">{formatNumber(g.victims7d)}</span>,
      sortValue: (g) => g.victims7d,
    },
    {
      key: 'victimsTotal',
      header: 'Total',
      render: (g) => <span className="font-mono text-mini text-body">{formatNumber(g.victimsTotal)}</span>,
      sortValue: (g) => g.victimsTotal,
    },
    {
      key: 'targets',
      header: 'BH targets',
      render: (g) => <MutedCell>{g.breachHouseTargets ?? null}</MutedCell>,
      sortValue: (g) => g.breachHouseTargets ?? 0,
    },
    { key: 'sources', header: 'Sources', render: (g) => <MutedCell>{g.sources.join(', ')}</MutedCell> },
    {
      key: 'seen',
      header: 'Last seen',
      render: (g) => <MutedCell>{timeAgo(g.lastSeen ?? g.breachHouseRecent)}</MutedCell>,
      sortValue: (g) => g.lastSeen ?? g.breachHouseRecent ?? '',
    },
  ];
  const d = detail.data;

  return (
    <div className="space-y-4">
      <SocPanel>
        <div className="flex flex-wrap items-end gap-3">
          <Field label="Group" value={q} onChange={setQ} placeholder="Search merged groups" />
          <SelectField
            label="Status"
            value={status}
            onChange={setStatus}
            options={[
              { value: 'all', label: 'Any status' },
              { value: 'online', label: 'Online' },
              { value: 'offline', label: 'Offline' },
              { value: 'unknown', label: 'Unknown' },
            ]}
          />
          <SelectField
            label="Source"
            value={source}
            onChange={setSource}
            options={[
              { value: 'all', label: 'All sources' },
              { value: 'directory', label: 'Directory' },
              { value: 'breachhouse', label: 'BreachHouse' },
              { value: 'breach-watch', label: 'Breach Watch' },
              { value: 'ransomscope', label: 'RansomScope' },
              { value: 'live', label: 'Live claims' },
            ]}
          />
          <SelectField
            label="Sort"
            value={sort}
            onChange={setSort}
            options={[
              { value: 'recent', label: 'Recently seen' },
              { value: 'name', label: 'Name' },
              { value: 'victims', label: '7d victims' },
              { value: 'total', label: 'Total victims' },
              { value: 'targets', label: 'BH targets' },
            ]}
          />
          <label className="flex items-center gap-2 pb-1.5 font-mono text-mini text-muted">
            <input
              type="checkbox"
              checked={activeWeek}
              onChange={(e) => setActiveWeek(e.target.checked)}
              className="accent-brand-600"
            />
            Active this week
          </label>
          <label className="flex items-center gap-2 pb-1.5 font-mono text-mini text-muted">
            <input
              type="checkbox"
              checked={hasProfile}
              onChange={(e) => setHasProfile(e.target.checked)}
              className="accent-brand-600"
            />
            Has profile
          </label>
        </div>
      </SocPanel>
      {!data ? (
        <QueryState loading={loading} error={error} onRetry={refetch} />
      ) : (
        <>
          <p className="font-mono text-mini text-muted">
            {formatNumber(data.total)} merged groups · {formatNumber(data.counts.directory ?? 0)} directory /{' '}
            {formatNumber(data.counts.breachhouse ?? 0)} BreachHouse / {formatNumber(data.counts.ransomscope ?? 0)}{' '}
            RansomScope
          </p>
          <TabAi
            surface="Groups"
            items={data.groups.map((g) => ({
              title: g.name,
              body: `${g.victimsTotal} victims · ${g.victims7d} in 7d · sources: ${g.sources.join(', ')}`,
              source: g.online === true ? 'online' : g.online === false ? 'offline' : 'unknown',
            }))}
          />
          <DataTable
            columns={columns}
            rows={data.groups}
            rowKey={(g) => g.slug}
            empty="No groups match these filters."
            onRowClick={(g) => setSelected(g.slug)}
          />
        </>
      )}
      {selected && (
        <SocPanel className="border border-brand-600/40">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h3 className="font-display text-xl font-semibold text-heading">{d?.group?.name ?? selected}</h3>
              <p className="mt-1 max-w-3xl text-mini text-muted">
                {d?.group?.blurb ||
                  d?.directory?.description ||
                  d?.ransomscope?.description ||
                  'No profile text available.'}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <PostAnalysisButton
                title={`Ransomware group: ${d?.group?.name ?? selected}`}
                description={d?.group?.blurb || d?.directory?.description || d?.ransomscope?.description || ''}
                source="Ransomware Hub · Groups"
                link={d?.group?.ransomScopeUrl ?? undefined}
              />
              <button type="button" onClick={() => openReport(selected)} className={buttonCls}>
                Open in Ransom Report →
              </button>
            </div>
          </div>
          {!d ? (
            <QueryState loading={detail.loading} error={detail.error} onRetry={detail.refetch} />
          ) : (
            <div className="mt-4 space-y-4">
              <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
                <SocKpi label="7d claims" value={formatNumber(d.group.victims7d)} severity="high" />
                <SocKpi label="Total victims" value={formatNumber(d.group.victimsTotal)} />
                <SocKpi label="BH targets" value={formatNumber(d.breachhouse.targets ?? 0)} />
                <SocKpi label="Breach Watch" value={formatNumber(d.breachWatch?.count ?? 0)} />
              </div>
              <div className="flex flex-wrap gap-3 font-mono text-mini text-muted">
                <span>Sources: {d.group.sources.join(', ') || '—'}</span>
                <span>Origins: {d.group.origins.join(', ') || '—'}</span>
                <SmartLink href={d.breachhouse.url}>BreachHouse</SmartLink>
                <SmartLink href={d.ransomscope?.url ?? null}>RansomScope</SmartLink>
              </div>
              {d.liveVictims.length > 0 && (
                <div>
                  <h4 className="mb-2 font-mono text-mini uppercase tracking-wider text-muted">Recent claims</h4>
                  <div className="space-y-1">
                    {d.liveVictims.map((v, i) => (
                      <div
                        key={`${v.victim}-${i}`}
                        className="flex items-center justify-between gap-3 border-b border-line-1 py-1 text-mini"
                      >
                        <span className="flex min-w-0 items-center gap-2">
                          <VictimProof victim={v.victim} group={v.group} url={v.screen_url} />
                          <span className="truncate text-body">{v.victim}</span>
                        </span>
                        <span className="shrink-0 text-muted">{timeAgo(v.discovered)}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </SocPanel>
      )}
    </div>
  );
}

/* ─── Countries / industries ───────────────────────────────────────── */

function CountriesTab({ refreshKey }: { refreshKey: number }): JSX.Element {
  const [q, setQ] = useState('');
  const params = new URLSearchParams({ limit: '300' });
  if (q) params.set('q', q);
  const { data, loading, error, refetch } = useDataFetch<CountryResponse>({
    url: intelUrl(`/countries?${params}`, refreshKey),
  });
  const columns: DataTableColumn<IntelCountry>[] = [
    {
      key: 'name',
      header: 'Country',
      render: (c) => <span className="text-body">{c.name}</span>,
      sortValue: (c) => c.name,
    },
    { key: 'code', header: 'Code', render: (c) => <MutedCell>{c.code}</MutedCell> },
    {
      key: 'ransomware',
      header: 'Ransomware',
      render: (c) => <span className="font-mono text-mini text-body">{formatNumber(c.ransomware)}</span>,
      sortValue: (c) => c.ransomware,
    },
    {
      key: 'breaches',
      header: 'Breaches',
      render: (c) => <span className="font-mono text-mini text-body">{formatNumber(c.breaches)}</span>,
      sortValue: (c) => c.breaches,
    },
    {
      key: 'leads',
      header: 'Leads',
      render: (c) => <span className="font-mono text-mini text-body">{formatNumber(c.leads)}</span>,
      sortValue: (c) => c.leads,
    },
    {
      key: 'breachWatch',
      header: 'Breach Watch',
      render: (c) => <span className="font-mono text-mini text-body">{formatNumber(c.breachWatch)}</span>,
      sortValue: (c) => c.breachWatch,
    },
    {
      key: 'total',
      header: 'Total',
      render: (c) => (
        <span className="font-mono text-mini text-brand-600 dark:text-brand-400">{formatNumber(c.total)}</span>
      ),
      sortValue: (c) => c.total,
    },
    { key: 'link', header: 'Source', render: (c) => <SmartLink href={c.url}>Open</SmartLink> },
  ];
  return (
    <div className="space-y-4">
      <SocPanel>
        <Field label="Country" value={q} onChange={setQ} placeholder="Name or ISO code" />
      </SocPanel>
      {!data ? (
        <QueryState loading={loading} error={error} onRetry={refetch} />
      ) : (
        <>
          <p className="font-mono text-mini text-muted">
            {formatNumber(data.total)} countries · {formatNumber(data.breachWatchTotal)} Breach Watch rows with country
            attribution
          </p>
          <TabAi
            surface="Countries"
            items={data.countries.map((c) => ({
              title: c.name,
              body: `${c.total} victims · ${c.breachWatch} Breach Watch rows`,
              source: c.code,
            }))}
          />
          <DataTable
            columns={columns}
            rows={data.countries}
            rowKey={(c) => c.code}
            empty="No countries match."
            initialSort={{ key: 'total', dir: 'desc' }}
          />
        </>
      )}
    </div>
  );
}

function IndustriesTab({ windowDays, refreshKey }: { windowDays: number; refreshKey: number }): JSX.Element {
  const [q, setQ] = useState('');
  const params = new URLSearchParams({ limit: '300', days: String(windowDays) });
  if (q) params.set('q', q);
  const { data, loading, error, refetch } = useDataFetch<IndustryResponse>({
    url: intelUrl(`/industries?${params}`, refreshKey),
  });
  const columns: DataTableColumn<IntelIndustry>[] = [
    {
      key: 'name',
      header: 'Industry',
      render: (s) => <span className="text-body">{s.name}</span>,
      sortValue: (s) => s.name,
    },
    {
      key: 'victims',
      header: 'BH victims',
      render: (s) => <span className="font-mono text-mini text-body">{formatNumber(s.victims)}</span>,
      sortValue: (s) => s.victims,
    },
    {
      key: 'share',
      header: 'Share',
      render: (s) => <span className="font-mono text-mini text-muted">{s.sharePct}%</span>,
      sortValue: (s) => s.sharePct,
    },
    {
      key: 'live',
      header: 'Live claims',
      render: (s) => (
        <span className="font-mono text-mini text-rose-600 dark:text-rose-400">{formatNumber(s.liveClaims)}</span>
      ),
      sortValue: (s) => s.liveClaims,
    },
    { key: 'link', header: 'Source', render: (s) => <SmartLink href={s.url}>Open</SmartLink> },
  ];
  return (
    <div className="space-y-4">
      <SocPanel>
        <Field label="Industry" value={q} onChange={setQ} placeholder="Search sectors" />
      </SocPanel>
      {!data ? (
        <QueryState loading={loading} error={error} onRetry={refetch} />
      ) : (
        <>
          <p className="font-mono text-mini text-muted">
            {formatNumber(data.total)} industries · {formatNumber(data.bhTotalVictims)} BH victims ·{' '}
            {formatNumber(data.liveTotal)} live claims
          </p>
          <TabAi
            surface="Industries"
            items={data.sectors.map((s) => ({
              title: s.name,
              body: `${s.victims} BreachHouse victims (${s.sharePct}%) · ${s.liveClaims} live claims`,
            }))}
          />
          <DataTable
            columns={columns}
            rows={data.sectors}
            rowKey={(s) => s.slug}
            empty="No industries match."
            initialSort={{ key: 'victims', dir: 'desc' }}
          />
        </>
      )}
    </div>
  );
}

/* ─── TTPs / IOCs ──────────────────────────────────────────────────── */

type TtpKind = 'techniques' | 'detections' | 'cves';

function TtpsTab({ refreshKey }: { refreshKey: number }): JSX.Element {
  const [kind, setKind] = useState<TtpKind>('techniques');
  const [q, setQ] = useState('');
  const [tactic, setTactic] = useState('');
  const [ruleType, setRuleType] = useState('');
  const [group, setGroup] = useState('');
  const params = new URLSearchParams({ limit: '200', detection_limit: '100', cve_limit: '100' });
  if (q) params.set('q', q);
  if (tactic) params.set('tactic', tactic);
  if (ruleType) params.set('ruleType', ruleType);
  if (group) params.set('group', group);
  const { data, loading, error, refetch } = useDataFetch<TtpResponse>({ url: intelUrl(`/ttps?${params}`, refreshKey) });
  const tabs: Array<{ id: TtpKind; label: string }> = [
    { id: 'techniques', label: 'Techniques' },
    { id: 'detections', label: 'Detections' },
    { id: 'cves', label: 'CVEs' },
  ];
  const techniqueColumns: DataTableColumn<RscTechnique>[] = [
    {
      key: 'id',
      header: 'ID',
      render: (t) => <span className="font-mono text-mini text-brand-600 dark:text-brand-400">{t.techniqueId}</span>,
      sortValue: (t) => t.techniqueId,
    },
    {
      key: 'name',
      header: 'Technique',
      render: (t) => <span className="text-body">{t.name}</span>,
      sortValue: (t) => t.name,
    },
    { key: 'tactic', header: 'Tactic', render: (t) => <MutedCell>{t.tactic}</MutedCell> },
    { key: 'usedBy', header: 'Used by', render: (t) => <MutedCell>{t.usedBy.slice(0, 4).join(', ')}</MutedCell> },
    { key: 'link', header: 'Source', render: (t) => <SmartLink href={t.url}>Open</SmartLink> },
  ];
  const detectionColumns: DataTableColumn<RscDetection>[] = [
    {
      key: 'name',
      header: 'Rule',
      render: (d2) => <span className="text-body">{d2.name}</span>,
      sortValue: (d2) => d2.name,
    },
    { key: 'type', header: 'Type', render: (d2) => <MutedCell>{d2.ruleType}</MutedCell> },
    { key: 'group', header: 'Group', render: (d2) => <MutedCell>{d2.groupName}</MutedCell> },
    {
      key: 'confidence',
      header: 'Confidence',
      render: (d2) => <MutedCell>{d2.confidence}</MutedCell>,
      sortValue: (d2) => d2.confidence ?? 0,
    },
    { key: 'link', header: 'Source', render: (d2) => <SmartLink href={d2.url}>Open</SmartLink> },
  ];
  const cveColumns: DataTableColumn<RscCve>[] = [
    {
      key: 'id',
      header: 'CVE',
      render: (v) => <span className="font-mono text-mini text-rose-600 dark:text-rose-400">{v.cveId}</span>,
      sortValue: (v) => v.cveId,
    },
    {
      key: 'desc',
      header: 'Description',
      render: (v) => <span className="line-clamp-2 text-mini text-body">{v.description}</span>,
    },
    { key: 'vendor', header: 'Vendor', render: (v) => <MutedCell>{v.vendor}</MutedCell> },
    { key: 'product', header: 'Product', render: (v) => <MutedCell>{v.product}</MutedCell> },
  ];
  return (
    <div className="space-y-4">
      <SocPanel>
        <div className="flex flex-wrap items-end gap-3">
          <Field label="Search" value={q} onChange={setQ} placeholder="Technique, rule, CVE…" />
          <Field label="Tactic" value={tactic} onChange={setTactic} placeholder="e.g. Impact" />
          <Field label="Rule type" value={ruleType} onChange={setRuleType} placeholder="e.g. sigma" />
          <Field label="Group" value={group} onChange={setGroup} placeholder="Actor name" />
        </div>
      </SocPanel>
      {!data ? (
        <QueryState loading={loading} error={error} onRetry={refetch} />
      ) : (
        <>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <SocKpi label="Techniques" value={formatNumber(data.totals.techniques ?? 0)} />
            <SocKpi label="Detections" value={formatNumber(data.totals.detections ?? 0)} />
            <SocKpi label="CVEs" value={formatNumber(data.totals.cves ?? 0)} />
            <SocKpi label="Tactics" value={formatNumber(data.totals.tactics ?? 0)} />
          </div>
          <div className="grid gap-4 lg:grid-cols-2">
            <SocPanel>
              <SocSection title="Tactics">
                <SocBar
                  items={data.tactics.map((t, i) => ({
                    label: t.tactic,
                    value: t.techniques,
                    color: CHART_RANK[i % CHART_RANK.length],
                  }))}
                  emptyText="No tactics."
                />
              </SocSection>
            </SocPanel>
            <SocPanel>
              <SocSection title="Detection rule types">
                <SocBar
                  items={data.ruleTypes.map((r, i) => ({
                    label: r.ruleType,
                    value: r.count,
                    color: CHART_RANK[i % CHART_RANK.length],
                  }))}
                  emptyText="No detections."
                />
              </SocSection>
            </SocPanel>
          </div>
          <TabAi
            surface="TTPs"
            items={[
              ...data.techniques.slice(0, 20).map((t) => ({
                title: `${t.techniqueId} ${t.name}`,
                body: t.tactic ?? '',
                source: 'technique',
              })),
              ...data.detections.slice(0, 10).map((d2) => ({
                title: d2.name,
                body: d2.ruleType,
                source: 'detection',
              })),
              ...data.cves.slice(0, 10).map((v) => ({
                title: v.cveId,
                body: v.description,
                source: 'cve',
              })),
            ]}
          />
          <TabStrip tabs={tabs} active={kind} onChange={setKind} label="TTP result type" />
          {kind === 'techniques' && (
            <DataTable
              columns={techniqueColumns}
              rows={data.techniques}
              rowKey={(t) => t.id}
              empty="No techniques match."
              initialSort={{ key: 'id', dir: 'asc' }}
            />
          )}
          {kind === 'detections' && (
            <DataTable
              columns={detectionColumns}
              rows={data.detections}
              rowKey={(d2) => d2.id}
              empty="No detections match."
            />
          )}
          {kind === 'cves' && (
            <DataTable columns={cveColumns} rows={data.cves} rowKey={(v) => v.id} empty="No CVEs match." />
          )}
        </>
      )}
    </div>
  );
}

function IocsTab({ refreshKey }: { refreshKey: number }): JSX.Element {
  const [q, setQ] = useState('');
  const [type, setType] = useState('');
  const [group, setGroup] = useState('');
  const params = new URLSearchParams({ limit: '300' });
  if (q) params.set('q', q);
  if (type) params.set('type', type);
  if (group) params.set('group', group);
  const { data, loading, error, refetch } = useDataFetch<IocResponse>({ url: intelUrl(`/iocs?${params}`, refreshKey) });
  const columns: DataTableColumn<RscIoc>[] = [
    {
      key: 'type',
      header: 'Type',
      render: (i) => <span className="font-mono text-mini text-brand-600 dark:text-brand-400">{i.type}</span>,
      sortValue: (i) => i.type,
    },
    {
      key: 'value',
      header: 'Indicator',
      render: (i) => <span className="break-all font-mono text-mini text-body">{i.value}</span>,
    },
    {
      key: 'pattern',
      header: 'STIX pattern',
      render: (i) => <span className="line-clamp-2 break-all font-mono text-mini text-muted">{i.pattern}</span>,
    },
    { key: 'group', header: 'Group', render: (i) => <MutedCell>{i.groupName}</MutedCell> },
    {
      key: 'confidence',
      header: 'Confidence',
      render: (i) => <MutedCell>{i.confidence}</MutedCell>,
      sortValue: (i) => i.confidence ?? 0,
    },
    { key: 'link', header: 'Source', render: (i) => <SmartLink href={i.url}>Open</SmartLink> },
  ];
  return (
    <div className="space-y-4">
      <SocPanel>
        <div className="flex flex-wrap items-end gap-3">
          <Field label="Search" value={q} onChange={setQ} placeholder="IOC value or pattern" />
          <Field label="Type" value={type} onChange={setType} placeholder="sha256, domain…" />
          <Field label="Group" value={group} onChange={setGroup} placeholder="Actor name" />
        </div>
      </SocPanel>
      {!data ? (
        <QueryState loading={loading} error={error} onRetry={refetch} />
      ) : (
        <>
          <p className="font-mono text-mini text-muted">
            {formatNumber(data.total)} matching of {formatNumber(data.corpus)} mirrored indicators (declared{' '}
            {formatNumber(data.declaredCount)})
          </p>
          <div className="flex flex-wrap gap-2">
            {data.types.slice(0, 12).map((t) => (
              <button key={t.type} type="button" onClick={() => setType(t.type)} className={buttonCls}>
                {t.type} · {formatNumber(t.count)}
              </button>
            ))}
          </div>
          <TabAi
            surface="IOCs"
            items={data.iocs.map((i) => ({
              title: `${i.type}: ${i.value}`,
              body: i.pattern,
              source: i.groupName ?? 'RansomScope',
            }))}
          />
          <DataTable columns={columns} rows={data.iocs} rowKey={(i) => i.id} empty="No indicators match." />
        </>
      )}
    </div>
  );
}

/* ─── Breaches / sources / search ──────────────────────────────────── */

function BreachesTab({ windowDays, refreshKey }: { windowDays: number; refreshKey: number }): JSX.Element {
  const [q, setQ] = useState('');
  const [source, setSource] = useState('all');
  const [kind, setKind] = useState('all');
  const [country, setCountry] = useState('');
  const [group, setGroup] = useState('');
  const params = new URLSearchParams({ limit: '300', days: String(windowDays) });
  if (q) params.set('q', q);
  if (source !== 'all') params.set('source', source);
  if (kind !== 'all') params.set('kind', kind);
  if (country) params.set('country', country);
  if (group) params.set('group', group);
  const { data, loading, error, refetch } = useDataFetch<BreachResponse>({
    url: intelUrl(`/breaches?${params}`, refreshKey),
  });
  const columns: DataTableColumn<IntelBreach>[] = [
    {
      key: 'title',
      header: 'Title',
      render: (b) => <span className="text-body">{b.title}</span>,
      sortValue: (b) => b.title,
    },
    { key: 'group', header: 'Actor', render: (b) => <MutedCell>{b.group}</MutedCell> },
    { key: 'kind', header: 'Kind', render: (b) => <MutedCell>{b.kind}</MutedCell> },
    { key: 'source', header: 'Source', render: (b) => <MutedCell>{b.source}</MutedCell> },
    { key: 'severity', header: 'Severity', render: (b) => <MutedCell>{b.severity}</MutedCell> },
    { key: 'country', header: 'Country', render: (b) => <MutedCell>{b.country}</MutedCell> },
    {
      key: 'discovered',
      header: 'Discovered',
      render: (b) => <MutedCell>{timeAgo(b.discovered)}</MutedCell>,
      sortValue: (b) => b.discovered ?? '',
    },
    { key: 'link', header: 'Detail', render: (b) => <SmartLink href={b.url || b.detailUrl}>Open</SmartLink> },
  ];
  return (
    <div className="space-y-4">
      <SocPanel>
        <div className="flex flex-wrap items-end gap-3">
          <Field label="Search" value={q} onChange={setQ} placeholder="Breach, actor, category…" />
          <SelectField
            label="Source"
            value={source}
            onChange={setSource}
            options={[
              { value: 'all', label: 'All sources' },
              { value: 'breach-watch', label: 'Breach Watch' },
              { value: 'breachhouse', label: 'BreachHouse' },
            ]}
          />
          <SelectField
            label="Kind"
            value={kind}
            onChange={setKind}
            options={[
              { value: 'all', label: 'All kinds' },
              { value: 'breach', label: 'Breach' },
              { value: 'lead', label: 'Lead' },
              { value: 'stealer', label: 'Stealer' },
            ]}
          />
          <Field label="Country" value={country} onChange={setCountry} placeholder="ISO code" />
          <Field label="Group" value={group} onChange={setGroup} placeholder="Actor name" />
        </div>
      </SocPanel>
      {!data ? (
        <QueryState loading={loading} error={error} onRetry={refetch} />
      ) : (
        <>
          <p className="font-mono text-mini text-muted">
            {formatNumber(data.total)} records · {formatNumber(data.counts.breaches ?? 0)} breaches /{' '}
            {formatNumber(data.counts.leads ?? 0)} leads / {formatNumber(data.counts.stealers ?? 0)} stealer logs
          </p>
          <TabAi
            surface="Breaches"
            items={data.breaches.map((b) => ({
              title: b.title,
              body: [b.group, b.kind, b.category, b.country].filter(Boolean).join(' · '),
              source: b.source,
            }))}
          />
          <DataTable columns={columns} rows={data.breaches} rowKey={(b) => b.id} empty="No breaches match." />
        </>
      )}
    </div>
  );
}

function SourcesTab({ refreshKey }: { refreshKey: number }): JSX.Element {
  const { data, loading, error, refetch } = useDataFetch<SourceResponse>({ url: intelUrl('/sources', refreshKey) });
  if (!data) return <QueryState loading={loading} error={error} onRetry={refetch} />;
  return (
    <div className="space-y-4">
      <p className="font-mono text-mini text-muted">
        Source registry generated {timeAgo(data.generatedAt)} · licences and redistribution policy shown as declared
        upstream.
      </p>
      <TabAi
        surface="Sources"
        items={data.sources.map((s) => ({
          title: s.name,
          body: s.description,
          source: s.license ?? 'licence not stated',
        }))}
        dayKey={dayKeyFor(data.generatedAt) ?? undefined}
      />
      <div className="grid gap-4 lg:grid-cols-2">
        {data.sources.map((s) => (
          <SocPanel key={s.id}>
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div>
                <h3 className="font-display text-lg font-semibold text-heading">{s.name}</h3>
                <p className="font-mono text-mini text-muted">{s.license || 'licence not stated'}</p>
              </div>
              <SmartLink
                href={s.site}
                className="font-mono text-mini text-brand-600 dark:text-brand-400 hover:underline"
              >
                <span className="inline-flex items-center gap-1">
                  Site <ExternalLink size={10} />
                </span>
              </SmartLink>
            </div>
            <p className="mt-2 text-mini text-body">{s.description}</p>
            <div className="mt-3 flex flex-wrap gap-2">
              {s.counts.map((c) => (
                <span
                  key={c.label}
                  className="rounded-lg border border-line-1 bg-surface-100 px-2 py-1 font-mono text-mini text-muted"
                >
                  {c.label}: <span className="text-heading">{formatNumber(c.value)}</span>
                </span>
              ))}
            </div>
            <div className="mt-3 flex flex-wrap gap-3">
              {s.links.map((l) => (
                <SmartLink
                  key={`${s.id}-${l.label}`}
                  href={l.url}
                  className="font-mono text-mini text-brand-600 dark:text-brand-400 hover:underline"
                >
                  {l.label}
                </SmartLink>
              ))}
            </div>
            {s.policy && s.policy.length > 0 && (
              <div className="mt-3 border-t border-line-1 pt-2">
                <h4 className="font-mono text-mini uppercase tracking-wider text-muted">Source policy</h4>
                <div className="mt-1 space-y-1">
                  {s.policy.map((p) => (
                    <div key={p.source} className="flex flex-wrap justify-between gap-2 text-mini">
                      <span className="text-body">{p.source}</span>
                      <span className="text-muted">
                        {p.status} · {p.redistribution}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
            {s.notes && s.notes.length > 0 && (
              <ul className="mt-3 list-inside list-disc space-y-1 text-mini text-muted">
                {s.notes.map((n, i) => (
                  <li key={i}>{n}</li>
                ))}
              </ul>
            )}
          </SocPanel>
        ))}
      </div>
    </div>
  );
}

function SearchTab({ refreshKey }: { refreshKey: number }): JSX.Element {
  const [input, setInput] = useState('');
  const [q, setQ] = useState('');
  const { data, loading, error, refetch } = useDataFetch<SearchResponse>({
    url: q ? intelUrl(`/search?q=${encodeURIComponent(q)}&limit=25`, refreshKey) : null,
  });
  const groups = useMemo(() => data?.groups ?? [], [data]);
  const counts = data?.counts ?? {};
  return (
    <div className="space-y-4">
      <SocPanel>
        <form
          className="flex flex-wrap items-end gap-3"
          onSubmit={(e) => {
            e.preventDefault();
            setQ(input.trim());
          }}
        >
          <Field
            label="Cross-source search"
            value={input}
            onChange={setInput}
            placeholder="Group, victim, CVE, IOC, country…"
          />
          <button
            type="submit"
            className="inline-flex items-center gap-1.5 rounded-lg border border-brand-600/40 bg-brand-600/10 px-3 py-1.5 font-mono text-mini text-brand-600 dark:text-brand-400"
          >
            <Search size={12} /> Search
          </button>
        </form>
      </SocPanel>
      {!q ? (
        <p className="py-8 text-center font-mono text-sm text-muted">
          Search across groups, victims, breaches, IOCs, techniques, countries and industries.
        </p>
      ) : !data ? (
        <QueryState loading={loading} error={error} onRetry={refetch} />
      ) : (
        <>
          <div className="flex flex-wrap gap-2">
            {Object.entries(counts).map(([k, v]) => (
              <span
                key={k}
                className="rounded-lg border border-line-1 bg-surface-100 px-2 py-1 font-mono text-mini text-muted"
              >
                {k}: <span className="text-heading">{formatNumber(Number(v))}</span>
              </span>
            ))}
          </div>
          <TabAi
            surface="Search"
            items={[
              ...(data.groups ?? []).map((g) => ({ title: g.name, body: 'group', source: 'group' })),
              ...(data.victims ?? []).map((v) => ({ title: v.victim, body: v.group ?? '', source: 'victim' })),
              ...(data.breaches ?? []).map((b) => ({ title: b.title, body: b.group ?? '', source: 'breach' })),
              ...(data.iocs ?? []).map((i) => ({ title: `${i.type}: ${i.value}`, body: i.pattern, source: 'ioc' })),
              ...(data.techniques ?? []).map((t) => ({
                title: `${t.techniqueId} ${t.name}`,
                body: t.tactic ?? '',
                source: 'technique',
              })),
            ]}
          />
          <div className="grid gap-4 lg:grid-cols-2">
            <SocPanel>
              <SocSection title="Groups">
                {groups.map((g) => (
                  <div key={g.slug} className="border-b border-line-1 py-1 text-mini text-body last:border-0">
                    {g.name}
                  </div>
                ))}
                {groups.length === 0 && <p className="text-mini text-muted italic">No matches.</p>}
              </SocSection>
            </SocPanel>
            <SocPanel>
              <SocSection title="Victims">
                {(data.victims ?? []).map((v) => (
                  <div key={v.id} className="border-b border-line-1 py-1 text-mini text-body last:border-0">
                    {v.victim} <span className="text-muted">— {v.group || v.origin}</span>
                  </div>
                ))}
                {(data.victims ?? []).length === 0 && <p className="text-mini text-muted italic">No matches.</p>}
              </SocSection>
            </SocPanel>
            <SocPanel>
              <SocSection title="Breaches">
                {(data.breaches ?? []).map((b) => (
                  <div key={b.id} className="border-b border-line-1 py-1 text-mini text-body last:border-0">
                    {b.title}
                  </div>
                ))}
                {(data.breaches ?? []).length === 0 && <p className="text-mini text-muted italic">No matches.</p>}
              </SocSection>
            </SocPanel>
            <SocPanel>
              <SocSection title="IOCs & techniques">
                {(data.iocs ?? []).map((i) => (
                  <div key={i.id} className="border-b border-line-1 py-1 font-mono text-mini text-body last:border-0">
                    {i.type}: {i.value}
                  </div>
                ))}
                {(data.techniques ?? []).map((t) => (
                  <div key={t.id} className="border-b border-line-1 py-1 font-mono text-mini text-body last:border-0">
                    {t.techniqueId}: {t.name}
                  </div>
                ))}
                {(data.iocs ?? []).length === 0 && (data.techniques ?? []).length === 0 && (
                  <p className="text-mini text-muted italic">No matches.</p>
                )}
              </SocSection>
            </SocPanel>
            <SocPanel>
              <SocSection title="Countries">
                {(data.countries ?? []).map((c) => (
                  <div key={c.code} className="border-b border-line-1 py-1 text-mini text-body last:border-0">
                    {c.name} <span className="text-muted">({formatNumber(c.total)})</span>
                  </div>
                ))}
                {(data.countries ?? []).length === 0 && <p className="text-mini text-muted italic">No matches.</p>}
              </SocSection>
            </SocPanel>
            <SocPanel>
              <SocSection title="Industries">
                {(data.industries ?? []).map((s) => (
                  <div key={s.slug} className="border-b border-line-1 py-1 text-mini text-body last:border-0">
                    {s.name} <span className="text-muted">({formatNumber(s.victims)})</span>
                  </div>
                ))}
                {(data.industries ?? []).length === 0 && <p className="text-mini text-muted italic">No matches.</p>}
              </SocSection>
            </SocPanel>
          </div>
        </>
      )}
    </div>
  );
}

/* ─── Hub shell ────────────────────────────────────────────────────── */

export default function RansomwareHub(): JSX.Element {
  const [activeTab, setActiveTab] = useHubTab(TABS, 'overview');
  const [, setSearchParams] = useSearchParams();
  const [windowDays, setWindowDays] = useState(7);
  const [refreshKey, setRefreshKey] = useState(0);
  const activeTabInfo = TABS.find((t) => t.id === activeTab);
  const isLegacy = (LEGACY_TABS as TabDef[]).some((t) => t.id === activeTab);

  const refresh = useCallback(() => setRefreshKey((k) => k + 1), []);
  const exportCsv = useCallback(async () => {
    try {
      const result = await fetchJson<VictimResponse>(`/api/v1/ransomware-intel/victims?days=${windowDays}&limit=500`);
      downloadCsv(`ransomware-intel-${windowDays}d-${new Date().toISOString().slice(0, 10)}.csv`, [
        ['victim', 'group', 'discovered', 'sector', 'country', 'source', 'link'],
        ...result.victims.map((v) => [
          v.victim,
          v.group ?? '',
          v.discovered ?? '',
          v.sector ?? '',
          v.country ?? '',
          v.origin,
          v.sourceUrl ?? '',
        ]),
      ]);
    } catch {
      /* export is best-effort — the visible table keeps its own data */
    }
  }, [windowDays]);

  // Opening a group from the overview seeds `?group=` so the Groups tab
  // starts filtered on it (the tab reads the param as its initial search).
  const openGroupFromOverview = useCallback(
    (group: string) => {
      setSearchParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          next.set('group', group);
          return next;
        },
        { replace: true }
      );
      setActiveTab('groups');
    },
    [setActiveTab, setSearchParams]
  );

  return (
    <DataPageLayout
      backTo="/threatintel"
      icon={<ShieldAlert size={28} />}
      title="Ransomware Hub"
      description="Unified ransomware and breach intelligence — victims, groups, geography, TTPs, indicators and sources, plus the legacy reporting tools."
      maxWidthClass="max-w-7xl"
      headerExtra={
        <div className="space-y-3">
          <ClusterTabs tabs={RANSOMWARE_TABS} ariaLabel="Ransomware intel cluster" />
          <TabStrip
            tabs={PRIMARY_TABS}
            active={activeTab}
            onChange={setActiveTab}
            label="Ransomware intelligence views"
          />
          <details className="border-t border-line-1 pt-2">
            <summary className="cursor-pointer font-mono text-mini uppercase tracking-wider text-muted">
              Legacy tools
            </summary>
            <div className="pt-2">
              <TabStrip tabs={LEGACY_TABS} active={activeTab} onChange={setActiveTab} label="Legacy ransomware tools" />
            </div>
          </details>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="font-mono text-mini text-muted">{activeTabInfo?.desc}</p>
            <div className="flex flex-wrap items-center gap-2">
              <div className="inline-flex overflow-hidden rounded-lg border border-line-1" aria-label="Time window">
                {[7, 30, 90].map((d) => (
                  <button
                    key={d}
                    type="button"
                    onClick={() => setWindowDays(d)}
                    aria-pressed={windowDays === d}
                    className={`px-2.5 py-1.5 font-mono text-mini transition-colors ${windowDays === d ? 'bg-brand-600/15 text-brand-600 dark:text-brand-400' : 'text-muted hover:text-heading'}`}
                  >
                    {d}D
                  </button>
                ))}
              </div>
              <button type="button" onClick={refresh} className={buttonCls} aria-label="Refresh data">
                <span className="inline-flex items-center gap-1.5">
                  <RefreshCw size={12} /> Refresh
                </span>
              </button>
              <button type="button" onClick={() => void exportCsv()} className={buttonCls}>
                <span className="inline-flex items-center gap-1.5">
                  <Download size={12} /> CSV
                </span>
              </button>
              <PostAnalysisButton
                title={activeTabInfo ? `Ransomware Hub: ${activeTabInfo.label}` : 'Ransomware Hub'}
                description={activeTabInfo?.desc ?? ''}
                source="Ransomware Hub"
              />
            </div>
          </div>
        </div>
      }
    >
      <div role="tabpanel" aria-label={activeTabInfo?.label ?? 'Ransomware Hub'}>
        {activeTab === 'overview' && (
          <OverviewTab
            windowDays={windowDays}
            refreshKey={refreshKey}
            onGroup={openGroupFromOverview}
            onTab={setActiveTab}
          />
        )}
        {activeTab === 'victims' && <VictimsTab windowDays={windowDays} refreshKey={refreshKey} />}
        {activeTab === 'groups' && <GroupsTab refreshKey={refreshKey} />}
        {activeTab === 'countries' && <CountriesTab refreshKey={refreshKey} />}
        {activeTab === 'industries' && <IndustriesTab windowDays={windowDays} refreshKey={refreshKey} />}
        {activeTab === 'ttps' && <TtpsTab refreshKey={refreshKey} />}
        {activeTab === 'iocs' && <IocsTab refreshKey={refreshKey} />}
        {activeTab === 'breaches' && <BreachesTab windowDays={windowDays} refreshKey={refreshKey} />}
        {activeTab === 'sources' && <SourcesTab refreshKey={refreshKey} />}
        {activeTab === 'search' && <SearchTab refreshKey={refreshKey} />}
        {isLegacy && (
          <Suspense fallback={<TabLoader />}>
            {activeTab === 'report' && <RansomReport embedded />}
            {activeTab === 'activity' && <RansomwareActivity embedded />}
            {activeTab === 'map' && <RansomwareMap embedded />}
            {activeTab === 'ransomwhere' && <Ransomwhere embedded />}
            {activeTab === 'recovery' && <RansomwareRecovery embedded />}
          </Suspense>
        )}
      </div>
    </DataPageLayout>
  );
}
