/**
 * IOC Radar — one surface over the indicator tooling.
 *
 * The `radar` tab is a new overview (KPIs, source mix, latest indicators and a
 * one-box pivot into the DFIR investigator). Every other tab lazy-embeds the
 * page that used to live at its own URL, so nothing was thrown away: the old
 * paths are query-preserving redirects into these tabs.
 */
import { Suspense, lazy, useMemo, useState, type FormEvent, type JSX } from 'react';
import { useNavigate } from 'react-router-dom';
import { Crosshair, Database, Globe2, Radar, Search, ShieldAlert, Target } from 'lucide-react';
import { DataPageLayout } from '../../components/DataPageLayout';
import { AiSummaryCard } from '../../components/intel/AiSummaryCard';
import { DataTable, type DataTableColumn } from '../../components/ui/DataTable';
import { TabLoader } from '../../components/ui/TabLoader';
import { SocDonut, SocBar, type BarItem, type DonutSlice } from '../../components/threatintel/soc/SocCharts';
import { SocKpi, SocPanel, SocSection } from '../../components/threatintel/soc/SocShell';
import { CHART_RANK } from '../../components/threatintel/soc/tone';
import { formatNumber, timeAgo } from '../../components/threatintel/soc/utils';
import { useDataFetch } from '../../hooks/useDataFetch';
import { useHubTab } from '../../hooks/useHubTab';

const LiveIocs = lazy(() => import('./LiveIocs'));
const IocEnrichment = lazy(() => import('./IocEnrichment'));
const IocFeedsPage = lazy(() => import('./IocFeedsPage'));
const EntityResolution = lazy(() => import('./EntityResolution'));
const C2Tracker = lazy(() => import('./C2Tracker'));
const C2Playbooks = lazy(() => import('./C2Playbooks'));
const ThreatMap = lazy(() => import('../dfir/ThreatMap'));
const IocCorrelation = lazy(() => import('./IocCorrelation'));

type TabId = 'radar' | 'live' | 'enrichment' | 'feeds' | 'entity' | 'c2' | 'c2-playbooks' | 'map' | 'correlation';

const TABS: Array<{ id: TabId; label: string; desc: string }> = [
  { id: 'radar', label: 'RADAR', desc: 'Indicator KPIs, source mix and a one-box pivot into the investigator' },
  { id: 'live', label: 'LIVE STREAM', desc: 'Real-time IOC feed from the registered provider roster' },
  { id: 'enrichment', label: 'ENRICHMENT', desc: 'Pivot and enrich any indicator across VT, AbuseIPDB, Shodan, OTX' },
  { id: 'feeds', label: 'FEEDS', desc: 'Structured indicator feeds ready for SIEM, EDR or CTI ingestion' },
  { id: 'entity', label: 'ENTITY', desc: 'Resolve entities across intel sources - actor, malware, campaign' },
  { id: 'c2', label: 'C2 TRACKER', desc: 'Live C2 infrastructure - Cobalt Strike, Sliver, Mythic and 30+ families' },
  { id: 'c2-playbooks', label: 'PLAYBOOKS', desc: 'MANTIS hunting catalog with favicon and JARM fingerprints' },
  { id: 'map', label: 'MAP', desc: 'Geo-visualization of IOCs by country and ASN' },
  { id: 'correlation', label: 'CORRELATION', desc: 'IOC correlation analysis with a timeline' },
];

const TOOL_TILES: Array<{ id: TabId; label: string; desc: string }> = [
  { id: 'live', label: 'Live IOC stream', desc: 'Multi-provider indicator firehose' },
  { id: 'enrichment', label: 'Enrichment', desc: 'Pivot one indicator across providers' },
  { id: 'feeds', label: 'IOC feeds', desc: 'Ingest-ready feed catalog' },
  { id: 'entity', label: 'Entity resolution', desc: 'Actor / malware / campaign joins' },
  { id: 'c2', label: 'C2 tracker', desc: 'Framework-attributed C2 endpoints' },
  { id: 'c2-playbooks', label: 'C2 playbooks', desc: 'Hunting queries + fingerprints' },
  { id: 'map', label: 'Threat map', desc: 'Country and ASN geography' },
  { id: 'correlation', label: 'Correlation', desc: 'Bundle and timeline analysis' },
];

/* ─── API shapes (only the fields the radar reads) ─────────────────── */

interface LiveItem {
  value: string;
  kind: 'ip' | 'url' | 'domain' | 'hash';
  source: string;
  context?: string;
  observed_at?: string;
  confidence_band?: 'high' | 'medium' | 'low';
}
interface LiveSource {
  id: string;
  ok: boolean;
  count: number;
}
interface LiveResponse {
  generated_at: string;
  sources: LiveSource[];
  registered_sources?: LiveSource[];
  total: number;
  items: LiveItem[];
}
interface C2Response {
  generated_at: string;
  count: number;
  frameworks: Record<string, number>;
}
interface ThreatMapResponse {
  generated_at: string;
  total_ips: number;
  countries: Array<{ country: string; count: number }>;
}

const KIND_COLOR: Record<string, string> = {
  ip: '#e11d48',
  url: '#f59e0b',
  domain: '#0ea5e9',
  hash: '#8b5cf6',
};

function RadarTab({ onOpenTool }: { onOpenTool: (id: TabId) => void }): JSX.Element {
  const navigate = useNavigate();
  const [input, setInput] = useState('');
  const live = useDataFetch<LiveResponse>({ url: '/api/v1/live-iocs' });
  const c2 = useDataFetch<C2Response>({ url: '/api/v1/c2-tracker' });
  const geo = useDataFetch<ThreatMapResponse>({ url: '/api/v1/threat-map' });

  const submit = (e: FormEvent): void => {
    e.preventDefault();
    const value = input.trim();
    if (value) navigate(`/dfir/ioc-investigate?indicator=${encodeURIComponent(value)}`);
  };

  const items = useMemo(() => live.data?.items ?? [], [live.data]);
  const sources = useMemo(() => {
    const all = live.data?.registered_sources ?? live.data?.sources ?? [];
    return all.filter((s) => s.ok && s.count > 0).sort((a, b) => b.count - a.count);
  }, [live.data]);

  const kindSlices: DonutSlice[] = useMemo(() => {
    const counts = new Map<string, number>();
    for (const i of items) counts.set(i.kind, (counts.get(i.kind) ?? 0) + 1);
    return [...counts.entries()]
      .sort((a, b) => b[1] - a[1])
      .map(([kind, value]) => ({ label: kind, value, color: KIND_COLOR[kind] ?? CHART_RANK[0] }));
  }, [items]);

  const sourceBars: BarItem[] = sources.slice(0, 12).map((s, i) => ({
    label: s.id,
    value: s.count,
    color: CHART_RANK[Math.min(i, CHART_RANK.length - 1)],
  }));

  const frameworkBars: BarItem[] = Object.entries(c2.data?.frameworks ?? {})
    .sort((a, b) => b[1] - a[1])
    .slice(0, 12)
    .map(([framework, count], i) => ({
      label: framework,
      value: count,
      color: CHART_RANK[Math.min(i, CHART_RANK.length - 1)],
    }));

  const columns: DataTableColumn<LiveItem>[] = [
    {
      key: 'value',
      header: 'Indicator',
      render: (i) => <span className="break-all font-mono text-mini text-body">{i.value}</span>,
      sortValue: (i) => i.value,
    },
    {
      key: 'kind',
      header: 'Type',
      render: (i) => <span className="font-mono text-mini text-brand-600 dark:text-brand-400">{i.kind}</span>,
    },
    { key: 'source', header: 'Source', render: (i) => <span className="text-mini text-muted">{i.source}</span> },
    {
      key: 'confidence',
      header: 'Confidence',
      render: (i) => <span className="text-mini text-muted">{i.confidence_band ?? '—'}</span>,
    },
    {
      key: 'observed',
      header: 'Observed',
      render: (i) => <span className="text-mini text-muted">{timeAgo(i.observed_at)}</span>,
      sortValue: (i) => i.observed_at ?? '',
    },
  ];

  return (
    <div className="space-y-6">
      <SocPanel>
        <form onSubmit={submit} className="flex flex-col gap-2 sm:flex-row sm:items-center">
          <label htmlFor="ioc-radar-search" className="sr-only">
            Search an indicator
          </label>
          <div className="relative flex-1">
            <Search size={14} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-muted" />
            <input
              id="ioc-radar-search"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="IP, domain, URL, hash or CVE - pivot into the investigator"
              className="w-full rounded-lg border border-line-1 bg-input-200 py-2 pl-9 pr-3 text-sm text-body placeholder:text-muted focus:border-brand-600 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-brand-600/40 bg-brand-600/10 px-4 py-2 font-mono text-mini text-brand-600 dark:text-brand-400"
          >
            <Crosshair size={13} /> Investigate
          </button>
        </form>
      </SocPanel>

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <SocKpi
          label="Live indicators"
          value={formatNumber(live.data?.total ?? items.length)}
          sub={live.data ? `snapshot ${timeAgo(live.data.generated_at)}` : 'loading…'}
          severity="critical"
          icon={<Radar size={15} />}
        />
        <SocKpi
          label="Active sources"
          value={formatNumber(sources.length)}
          sub={`${(live.data?.registered_sources ?? []).length || '…'} registered`}
          severity="high"
          icon={<Database size={15} />}
        />
        <SocKpi
          label="C2 endpoints"
          value={formatNumber(c2.data?.count ?? 0)}
          sub={`${Object.keys(c2.data?.frameworks ?? {}).length} frameworks`}
          severity="high"
          icon={<ShieldAlert size={15} />}
        />
        <SocKpi
          label="Geolocated IPs"
          value={formatNumber(geo.data?.total_ips ?? 0)}
          sub={`${geo.data?.countries.length ?? 0} countries`}
          severity="medium"
          icon={<Globe2 size={15} />}
        />
      </div>

      {items.length > 0 && (
        <AiSummaryCard
          surface="IOC Radar"
          items={items.slice(0, 30).map((i) => ({
            title: `${i.kind}: ${i.value}`,
            body: i.context ?? '',
            source: i.source,
          }))}
          requireAdmin={false}
          autoFetch={false}
        />
      )}

      <div className="grid gap-4 lg:grid-cols-2">
        <SocPanel>
          <SocSection title="Indicators by source">
            <SocBar items={sourceBars} emptyText={live.loading ? 'Loading…' : 'No active sources in this snapshot.'} />
          </SocSection>
        </SocPanel>
        <SocPanel>
          <SocSection title="Indicator mix">
            <SocDonut
              slices={kindSlices}
              legend
              size={160}
              centerLabel={formatNumber(items.length)}
              centerSub="sampled"
              emptyText={live.loading ? 'Loading…' : 'No indicators.'}
            />
          </SocSection>
        </SocPanel>
      </div>

      <SocPanel>
        <SocSection title="C2 frameworks">
          <SocBar items={frameworkBars} emptyText={c2.loading ? 'Loading…' : 'No C2 data.'} />
        </SocSection>
      </SocPanel>

      <section>
        <div className="mb-3 flex items-center justify-between gap-3">
          <h2 className="font-mono text-sm font-bold uppercase tracking-[0.15em] text-brand-600 dark:text-brand-400">
            Latest indicators
          </h2>
          <span className="font-mono text-mini text-muted">
            {live.data ? `${formatNumber(live.data.total)} total` : ''}
          </span>
        </div>
        <DataTable
          columns={columns}
          rows={items.slice(0, 25)}
          rowKey={(i, idx) => `${i.kind}:${i.value}:${idx}`}
          empty={live.loading ? 'Loading…' : (live.error ?? 'No indicators in this snapshot.')}
        />
      </section>

      <SocPanel>
        <SocSection title="Indicator workbench">
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
            {TOOL_TILES.map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => onOpenTool(t.id)}
                className="rounded-lg border border-line-1 bg-surface-100 p-3 text-left transition-colors hover:border-brand-500/50"
              >
                <span className="block font-mono text-mini font-semibold text-heading">{t.label}</span>
                <span className="mt-0.5 block text-micro text-muted">{t.desc}</span>
              </button>
            ))}
          </div>
        </SocSection>
      </SocPanel>
    </div>
  );
}

export default function IocHub(): JSX.Element {
  const [tab, setTab] = useHubTab(TABS, 'radar');
  const info = TABS.find((t) => t.id === tab);

  return (
    <DataPageLayout
      backTo="/threatintel"
      icon={<Target size={28} />}
      title="IOC Radar"
      description="Indicators of compromise in one place - live stream, enrichment, feeds, entity resolution, C2 tracking, geography and correlation."
      maxWidthClass="max-w-7xl"
      headerExtra={
        <nav role="tablist" aria-label="IOC views" className="flex flex-wrap gap-1 border-b border-line-1">
          {TABS.map((t) => (
            <button
              key={t.id}
              type="button"
              role="tab"
              aria-selected={tab === t.id}
              onClick={() => setTab(t.id)}
              className={`border-b-2 px-3 py-2 font-mono text-tool font-semibold transition-colors ${
                tab === t.id
                  ? 'border-brand-600 text-brand-600 dark:border-brand-400 dark:text-brand-400'
                  : 'border-transparent text-muted hover:text-heading'
              }`}
            >
              {t.label}
            </button>
          ))}
        </nav>
      }
    >
      <p className="mb-4 font-mono text-mini text-muted">{info?.desc}</p>
      <div role="tabpanel" aria-label={info?.label ?? 'IOC Radar'}>
        {tab === 'radar' && <RadarTab onOpenTool={setTab} />}
        <Suspense fallback={<TabLoader />}>
          {tab === 'live' && <LiveIocs />}
          {tab === 'enrichment' && <IocEnrichment />}
          {tab === 'feeds' && <IocFeedsPage />}
          {tab === 'entity' && <EntityResolution />}
          {tab === 'c2' && <C2Tracker />}
          {tab === 'c2-playbooks' && <C2Playbooks />}
          {tab === 'map' && <ThreatMap />}
          {tab === 'correlation' && <IocCorrelation />}
        </Suspense>
      </div>
    </DataPageLayout>
  );
}
