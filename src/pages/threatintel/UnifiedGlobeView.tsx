import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState, type JSX } from 'react';
import { PageMeta } from '../../components/PageMeta';
import { Sparkline } from '../../components/threatintel/Sparkline';
import { AiSummaryCard } from '../../components/intel/AiSummaryCard';
import { UnifiedPointPopup } from '../../components/threatintel/UnifiedPointPopup';
import { ThreatAnalysisPanel } from '../../components/threatintel/ThreatAnalysisPanel';
import { Modal } from '../../components/ui/Modal';
import { useDataFetch } from '../../hooks/useDataFetch';
import { synthesizeArcs, severityColor, type CtiPoint } from '../../components/threatintel/cti/geo';
import type { GlobalPulseResponse, PulseEvent } from './global-pulse-types';
import type { GhmIncident, GhmPatch } from './global-hack-map/types';
import { buildUnifiedDetail, type DetailContext } from '../../lib/unified-globe-detail';
import {
  fromPulse,
  fromGhm,
  fromCyberView,
  mergeUnified,
  filterUnified,
  unifiedStats,
  type CyberViewLike,
  type GhmIncidentLike,
  type UnifiedEvent,
  type UnifiedSeverity,
  type UnifiedCategory,
  type UnifiedSurface,
  type UnifiedFilter,
} from '../../lib/unified-globe';
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  Bot,
  Crosshair,
  Download,
  Globe2,
  Keyboard,
  Layers3,
  Maximize2,
  RefreshCw,
  Search,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';

/**
 * PANOPTICON Globe — one situation room built from three existing surfaces.
 *
 *  - Global Pulse  → live event plane (31 feeds, 36 layers, WS-backed 120s build)
 *  - Global Hack Map → geo-located breach victims + the "patch now" layer
 *  - CyberView      → curated 7-day event set (factual fields only)
 *
 * LICENCE BOUNDARY: Global Hack Map and CyberView upstreams do not permit code
 * reuse, and CyberView was relicensed proprietary on 2026-11-22. This page
 * vendors no upstream code, CSS, images or prose — only factual metadata and
 * deep links already mirrored by this platform. The prose-bearing CyberView
 * fields (summary/plain/exec/action) are never read; detail text here is
 * assembled locally from structured fields. See src/lib/unified-globe.ts.
 */

const CtiGlobe = lazy(() => import('../../components/threatintel/cti/CtiGlobe'));
const PulseMap = lazy(() => import('./PulseMap'));

interface CyberDocs {
  builtAt?: string;
  brief?: {
    generatedAt?: string;
    date?: string;
    headline?: string;
    plainSummary?: string;
    items?: Array<{ title?: string; why?: string; action?: string; eventId?: string }>;
  } | null;
  insights?: {
    generatedAt?: string;
    summary?: string;
    patterns?: Array<{
      id?: string;
      title?: string;
      kind?: string;
      confidence?: number;
      caveat?: string;
      eventIds?: string[];
    }>;
    ripples?: Array<{ eventId?: string; basis?: string; watchFor?: string[]; whoShouldCare?: string[] }>;
  } | null;
  kev?: Array<{
    cve?: string;
    name?: string;
    added?: string;
    due?: string;
    cvss?: number;
    epss?: number;
    ransomware?: boolean;
    product?: string;
  }>;
}

type FeedTab = 'feed' | 'brief' | 'insights' | 'exploited';

const NO_ARCS: never[] = [];
const SEVERITIES: UnifiedSeverity[] = ['critical', 'high', 'medium', 'low'];
const CATEGORIES: UnifiedCategory[] = [
  'incident',
  'breach',
  'ransomware',
  'vulnerability',
  'ioc',
  'outage',
  'policy',
  'report',
];
const WINDOWS: Array<{ id: NonNullable<UnifiedFilter['window']>; label: string }> = [
  { id: '24h', label: '24h' },
  { id: '7d', label: '7d' },
  { id: '30d', label: '30d' },
  { id: 'all', label: 'All' },
];
const QUICK_KINDS = ['ransomware', 'cve', 'ioc_activity', 'breach', 'kev'];

const pill = (on: boolean): string =>
  `px-3 py-1.5 rounded-full text-xs font-medium border transition-colors ${
    on ? 'bg-brand-600 text-white border-brand-600' : 'text-muted border-line-1 hover:border-brand-400'
  }`;

function timeAgo(ts: number): string {
  if (!ts) return '—';
  const s = Math.max(0, Math.round((Date.now() - ts) / 1000));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m`;
  if (s < 86400) return `${Math.floor(s / 3600)}h`;
  return `${Math.floor(s / 86400)}d`;
}

export default function UnifiedGlobeView(): JSX.Element {
  const {
    data: pulseData,
    loading,
    error,
    refetch,
  } = useDataFetch<GlobalPulseResponse>({
    url: '/api/v1/global-pulse',
    ttl: 60_000,
  });
  const { data: ghmIncidents } = useDataFetch<{ incidents?: GhmIncident[]; generatedAt?: string }>({
    url: '/data/global-hack-map/incidents.json',
    ttl: 600_000,
  });
  const { data: ghmPatches } = useDataFetch<{ patches?: GhmPatch[]; generatedAt?: string }>({
    url: '/data/global-hack-map/patches.json',
    ttl: 600_000,
  });
  const { data: cyberEvents } = useDataFetch<CyberViewLike[]>({
    url: '/data/cyberview/data/events.json',
    ttl: 600_000,
  });
  // Cross-source enrichment for the detail popup. Static mirrors are public;
  // the two live APIs are same-origin and already warmed by the Worker.
  const { data: trendingMirror } = useDataFetch<{
    items?: Array<{
      id: string;
      rank?: number;
      title?: string;
      severity?: string;
      cvss?: number | null;
      exploited?: boolean;
      people?: number;
      posts?: number;
      lastPostedAt?: string;
      url?: string;
    }>;
    generatedAt?: string;
  }>({ url: '/data/cve-intel/vulntracker-trending.json', ttl: 600_000 });
  const { data: tcMirror } = useDataFetch<{
    victims?: Array<{
      id: string;
      victim?: string;
      group?: string | null;
      sector?: string | null;
      country?: string | null;
      pubDate?: string;
      link?: string;
    }>;
  }>({ url: '/data/threat-intel/threatcluster/index.json', ttl: 600_000 });
  const { data: offseqMirror } = useDataFetch<{
    threats?: Array<{
      slug?: string;
      title?: string;
      severity?: string;
      cvssScore?: number | null;
      exploited?: boolean;
      knownExploitsInWild?: boolean;
      publishedDate?: string;
      cveId?: string;
      cveIds?: string[];
      url?: string;
      source?: string;
    }>;
  }>({ url: '/data/threat-intel/offseq/index.json', ttl: 600_000 });
  const { data: ransomwareRecent } = useDataFetch<{
    victims?: Array<{
      victim: string;
      group: string;
      discovered: string;
      source_url?: string;
      sector?: string;
      country?: string;
      origin?: string;
    }>;
  }>({ url: '/api/v1/ransomware-recent?limit=100', ttl: 300_000 });
  const { data: cyberDocs } = useDataFetch<CyberDocs>({
    url: '/data/cyberview/data/docs.json',
    ttl: 600_000,
  });

  const [mapMode, setMapMode] = useState<'3d' | '2d'>('3d');
  const [windowId, setWindowId] = useState<NonNullable<UnifiedFilter['window']>>('7d');
  const [lens, setLens] = useState<'all' | UnifiedSurface>('all');
  const [signalLane, setSignalLane] = useState<'all' | 'harm' | 'exploited' | 'trending'>('all');
  const [feedTab, setFeedTab] = useState<FeedTab>('feed');
  const [query, setQuery] = useState('');
  const [severities, setSeverities] = useState<Set<UnifiedSeverity>>(new Set(SEVERITIES));
  const [categories, setCategories] = useState<Set<UnifiedCategory>>(new Set());
  const [kinds, setKinds] = useState<Set<string>>(new Set());
  const [statuses, setStatuses] = useState<Set<string>>(new Set());
  const [selected, setSelected] = useState<UnifiedEvent | null>(null);
  const [autoPan, setAutoPan] = useState(false);
  const [layersOpen, setLayersOpen] = useState(false);
  const [helpOpen, setHelpOpen] = useState(false);
  const [briefOpen, setBriefOpen] = useState(false);
  const [agentsOpen, setAgentsOpen] = useState(false);
  const [affectedOpen, setAffectedOpen] = useState(false);
  const [analysisFor, setAnalysisFor] = useState<UnifiedEvent | null>(null);
  const [stack, setStack] = useState<string[]>(() => {
    try {
      return JSON.parse(localStorage.getItem('panopticon:globe:stack') ?? '[]') as string[];
    } catch {
      return [];
    }
  });
  const [stackInput, setStackInput] = useState('');
  const searchRef = useRef<HTMLInputElement>(null);
  const shellRef = useRef<HTMLDivElement>(null);

  const allEvents = useMemo(
    () =>
      mergeUnified(
        fromPulse((pulseData?.events ?? []) as PulseEvent[]),
        fromGhm((ghmIncidents?.incidents ?? []) as GhmIncidentLike[]),
        fromCyberView(cyberEvents ?? [])
      ),
    [pulseData, ghmIncidents, cyberEvents]
  );

  const filtered = useMemo(
    () =>
      filterUnified(allEvents, {
        q: query,
        window: windowId,
        severities,
        categories,
        kinds,
        status: statuses,
        surfaces: lens === 'all' ? undefined : new Set([lens]),
      }),
    [allEvents, query, windowId, severities, categories, kinds, statuses, lens]
  );

  const laneEvents = useMemo(() => {
    if (signalLane === 'harm')
      return filtered.filter((e) => e.kev || e.category === 'ransomware' || e.status === 'confirmed');
    if (signalLane === 'exploited')
      return filtered.filter((e) => e.category === 'vulnerability' && (e.kev || e.cves.length > 0));
    if (signalLane === 'trending') return filtered.filter((e) => e.trending || e.corroborated > 1);
    return filtered;
  }, [filtered, signalLane]);

  const stats = useMemo(() => unifiedStats(laneEvents), [laneEvents]);

  const signalLanes = useMemo(
    () => ({
      harm: filtered.filter((e) => e.kev || e.category === 'ransomware' || e.status === 'confirmed').length,
      exploited: filtered.filter((e) => e.category === 'vulnerability' && (e.kev || e.cves.length > 0)).length,
      trending: filtered.filter((e) => e.trending || e.corroborated > 1).length,
    }),
    [filtered]
  );

  const globePoints: CtiPoint[] = useMemo(
    () =>
      laneEvents.slice(0, 700).map((e) => ({
        id: e.id,
        lat: e.lat,
        lng: e.lng,
        severity: e.severity,
        count: 1,
        label: e.title,
        countryCode: '',
        kind: e.kind ?? e.category,
        source: e.source,
        description: e.detail,
      })),
    [laneEvents]
  );

  const arcs = useMemo(() => synthesizeArcs(globePoints.slice(0, 40)), [globePoints]);
  const focus = selected ? { lat: selected.lat, lng: selected.lng } : null;

  const detailContext = useMemo<DetailContext>(
    () => ({
      ghmIncidents: ghmIncidents?.incidents,
      ghmPatches: ghmPatches?.patches,
      trendingCves: trendingMirror?.items,
      tcVictims: tcMirror?.victims,
      offseqThreats: offseqMirror?.threats,
      cyberEvents: cyberEvents as DetailContext['cyberEvents'],
      pulseEvents: [
        ...(pulseData?.events ?? []),
        ...(ransomwareRecent?.victims ?? []).map((v, i) => ({
          id: `rr:${i}:${v.victim}`,
          kind: 'ransomware',
          title: `${v.victim} — ${v.group}`,
          timestamp: v.discovered,
          severity: 'critical' as const,
          source: v.group || v.origin || 'ransomware.live',
          url: v.source_url,
          country: v.country,
        })),
      ] as DetailContext['pulseEvents'],
    }),
    [ghmIncidents, ghmPatches, trendingMirror, tcMirror, offseqMirror, cyberEvents, pulseData, ransomwareRecent]
  );
  const detail = useMemo(
    () => (selected ? buildUnifiedDetail(selected, detailContext) : null),
    [selected, detailContext]
  );
  const sparkValues = useMemo(() => stats.byDay.slice(-14).map((d) => d.count), [stats.byDay]);
  const briefItems = useMemo(
    () => filtered.slice(0, 50).map((e) => ({ title: e.title, body: e.detail, source: e.url })),
    [filtered]
  );
  const affectedEvents = useMemo(
    () => filtered.filter((e) => stack.some((s) => `${e.title} ${e.detail}`.toLowerCase().includes(s.toLowerCase()))),
    [filtered, stack]
  );

  const toggleSeverity = (s: UnifiedSeverity) =>
    setSeverities((prev) => {
      const next = new Set(prev);
      if (next.has(s)) next.delete(s);
      else next.add(s);
      return next;
    });
  const toggleCategory = (c: UnifiedCategory) =>
    setCategories((prev) => {
      const next = new Set(prev);
      if (next.has(c)) next.delete(c);
      else next.add(c);
      return next;
    });
  const toggleKind = (k: string) =>
    setKinds((prev) => {
      const next = new Set(prev);
      if (next.has(k)) next.delete(k);
      else next.add(k);
      return next;
    });
  const toggleStatus = (s: string) =>
    setStatuses((prev) => {
      const next = new Set(prev);
      if (next.has(s)) next.delete(s);
      else next.add(s);
      return next;
    });

  const addStack = () => {
    const v = stackInput.trim();
    if (!v || stack.includes(v)) return;
    const next = [...stack, v];
    setStack(next);
    localStorage.setItem('panopticon:globe:stack', JSON.stringify(next));
    setStackInput('');
  };

  const exportCsv = useCallback(() => {
    const head = 'id,surface,category,severity,date,country,title,source,url\n';
    const rows = filtered
      .map((e) =>
        [
          e.id,
          e.surface,
          e.category,
          e.severity,
          e.timestamp,
          e.country ?? '',
          `"${e.title.replace(/"/g, '""')}"`,
          e.source,
          e.url ?? '',
        ].join(',')
      )
      .join('\n');
    const url = URL.createObjectURL(new Blob([head + rows], { type: 'text/csv' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = `panopticon-globe-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  }, [filtered]);

  const toggleFullscreen = useCallback(() => {
    if (document.fullscreenElement) void document.exitFullscreen();
    else void shellRef.current?.requestFullscreen();
  }, []);

  useEffect(() => {
    const onKey = (ev: KeyboardEvent) => {
      const target = ev.target as HTMLElement | null;
      if (target && ['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName)) {
        if (ev.key === 'Escape') (target as HTMLInputElement).blur();
        return;
      }
      if (ev.key === '/' || ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === 'k')) {
        ev.preventDefault();
        searchRef.current?.focus();
      } else if (ev.key === 'Escape') {
        setSelected(null);
        setBriefOpen(false);
        setAgentsOpen(false);
        setHelpOpen(false);
        setAffectedOpen(false);
        setAnalysisFor(null);
      } else if (ev.key === '1') setMapMode('3d');
      else if (ev.key === '2') setMapMode('2d');
      else if (ev.key.toLowerCase() === 'f') toggleFullscreen();
      else if (ev.key.toLowerCase() === 'r') refetch();
      else if (ev.key === '?') setHelpOpen(true);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [refetch, toggleFullscreen]);

  const generatedAt = pulseData?.generated_at ?? ghmIncidents?.generatedAt ?? null;
  const patches = ghmPatches?.patches ?? [];
  const newestEventTs = allEvents.reduce((m, e) => Math.max(m, e.ts), 0);
  const mirrorAgeH = newestEventTs ? (Date.now() - newestEventTs) / 3600_000 : 0;

  return (
    <div ref={shellRef} className="relative min-h-dvh w-full overflow-hidden bg-surface-100 dark:bg-[#070b13]">
      <PageMeta
        title="PANOPTICON Globe — unified situation room"
        description="One live globe merging Global Pulse, Global Hack Map and CyberView factual intel."
        section="Threat Intel"
      />

      {/* ── Top HUD ─────────────────────────────────────────────────────── */}
      <header className="relative z-20 border-b border-line-1 bg-surface-100/95 dark:bg-[#0b101b]/95 backdrop-blur px-4 py-3">
        <div className="flex flex-wrap items-center gap-x-5 gap-y-3">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-xl bg-cyan-500/10 border border-cyan-500/30 text-cyan-500">
              <Globe2 size={22} />
            </div>
            <div>
              <h1 className="text-base font-semibold text-heading leading-tight">PANOPTICON Globe</h1>
              <p className="text-[11px] text-muted flex items-center gap-2">
                <span className="inline-block w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse" />
                Unified situation room ·{' '}
                {generatedAt ? `stream ${timeAgo(Date.parse(generatedAt))} ago` : 'connecting…'}
                {mirrorAgeH > 48 && (
                  <span className="text-amber-600 dark:text-amber-400">
                    · newest source event {timeAgo(newestEventTs)} ago. Static mirrors may be stale
                  </span>
                )}
              </p>
            </div>
          </div>

          {/* Segmented signal rail (from Global Pulse) */}
          <div className="flex-1 grid grid-cols-2 lg:grid-cols-4 divide-x divide-line-1 border border-line-1 rounded-xl overflow-hidden min-w-[420px]">
            <RailCell label="Events" value={stats.total.toLocaleString()} sub={`${stats.geo} geo-located`}>
              <Sparkline values={sparkValues} width={88} height={22} />
            </RailCell>
            <RailCell
              label="Severity mix"
              value={`${stats.bySeverity.critical + stats.bySeverity.high}`}
              sub="critical + high"
            >
              <div className="flex gap-0.5 mt-1">
                {SEVERITIES.map((s) => (
                  <button
                    key={s}
                    onClick={() => toggleSeverity(s)}
                    aria-pressed={severities.has(s)}
                    title={`${s}: ${stats.bySeverity[s]}`}
                    className="h-1.5 rounded-full transition-all"
                    style={{
                      width: `${Math.max(4, (stats.bySeverity[s] / Math.max(1, stats.total)) * 100)}%`,
                      background: severityColor(s),
                      opacity: severities.has(s) ? 1 : 0.25,
                    }}
                  />
                ))}
              </div>
            </RailCell>
            <RailCell label="Corroboration" value={`${stats.corroborated}`} sub="seen on 2+ surfaces">
              <span className="text-[10px] text-cyan-500">
                {stats.bySurface.pulse} live · {stats.bySurface.ghm} breach · {stats.bySurface.cyberview} verified
              </span>
            </RailCell>
            <RailCell
              label="Stream"
              value={loading ? '…' : 'Live'}
              sub={`${Object.keys(pulseData?.layers ?? {}).length} layers`}
            >
              <span className="text-[10px] text-muted">
                {mapMode === '3d' ? '3D globe' : '2D map'} · {windowId}
              </span>
            </RailCell>
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            <div className="relative">
              <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted" />
              <input
                ref={searchRef}
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search events, CVEs, victims…  /"
                aria-label="Search unified globe"
                className="w-56 pl-9 pr-3 py-2 rounded-control text-sm bg-input-200 border border-line-input text-heading placeholder:text-muted"
              />
            </div>
            <div className="flex rounded-xl border border-line-1 overflow-hidden">
              {WINDOWS.map((w) => (
                <button key={w.id} onClick={() => setWindowId(w.id)} className={pill(windowId === w.id)}>
                  {w.label}
                </button>
              ))}
            </div>
            <button
              onClick={() => setMapMode((m) => (m === '3d' ? '2d' : '3d'))}
              className={pill(true)}
              title="Toggle map mode (1 / 2)"
            >
              {mapMode === '3d' ? '3D' : '2D'}
            </button>
            <button
              onClick={() => setAutoPan((v) => !v)}
              aria-pressed={autoPan}
              className={pill(autoPan)}
              title="Auto-pan"
            >
              <Activity size={13} />
            </button>
            <button
              onClick={() => setLayersOpen((v) => !v)}
              aria-pressed={layersOpen}
              className={pill(layersOpen)}
              title="Filters"
            >
              <Layers3 size={13} />
            </button>
            <button onClick={() => setHelpOpen(true)} className={pill(false)} title="Keyboard shortcuts (?)">
              <Keyboard size={13} />
            </button>
            <button onClick={() => setBriefOpen(true)} className={pill(false)} title="Daily brief">
              <Sparkles size={13} />
            </button>
            <button onClick={() => setAgentsOpen(true)} className={pill(false)} title="For agents">
              <Bot size={13} />
            </button>
            <button onClick={() => setAffectedOpen(true)} className={pill(false)} title="Am I affected?">
              <Crosshair size={13} />
            </button>
            <button onClick={() => void refetch()} className={pill(false)} title="Refresh (R)">
              <RefreshCw size={13} />
            </button>
            <button onClick={exportCsv} className={pill(false)} title="Export CSV">
              <Download size={13} />
            </button>
            <button onClick={toggleFullscreen} className={pill(false)} title="Fullscreen (F)">
              <Maximize2 size={13} />
            </button>
            <a href="/threatintel/catalog" className={pill(false)} title="Browse all surfaces">
              <ArrowUpRight size={13} />
            </a>
          </div>
        </div>
      </header>

      {/* ── Filter tray ─────────────────────────────────────────────────── */}
      {layersOpen && (
        <div className="relative z-20 border-b border-line-1 bg-surface-100 dark:bg-[#0b101b]/95 px-4 py-3 flex flex-wrap gap-x-6 gap-y-3">
          <FilterGroup label="Surfaces">
            {(
              [
                ['all', 'All'],
                ['pulse', 'Live (Pulse)'],
                ['ghm', 'Breaches (GHM)'],
                ['cyberview', 'Verified (CyberView)'],
              ] as const
            ).map(([id, label]) => (
              <button key={id} onClick={() => setLens(id)} className={pill(lens === id)}>
                {label}
              </button>
            ))}
          </FilterGroup>
          <FilterGroup label="Kind">
            {QUICK_KINDS.map((k) => (
              <button key={k} onClick={() => toggleKind(k)} className={pill(kinds.has(k))}>
                {k.replace('_', ' ')}
              </button>
            ))}
          </FilterGroup>
          <FilterGroup label="Status">
            {['confirmed', 'reported', 'claimed', 'disputed'].map((s) => (
              <button key={s} onClick={() => toggleStatus(s)} className={pill(statuses.has(s))}>
                {s}
              </button>
            ))}
          </FilterGroup>
          <FilterGroup label="Category">
            {CATEGORIES.map((c) => (
              <button key={c} onClick={() => toggleCategory(c)} className={pill(categories.has(c))}>
                {c}
              </button>
            ))}
          </FilterGroup>
          <p className="ml-auto self-center text-[11px] text-muted max-w-xs">
            Factual metadata + deep links only. Upstream code, images and prose are not vendored.
          </p>
        </div>
      )}

      {/* ── Map stage ───────────────────────────────────────────────────── */}
      <div className="relative flex" style={{ height: 'calc(100dvh - 84px)' }}>
        <div className="absolute inset-0">
          <Suspense fallback={<MapFallback />}>
            {mapMode === '3d' ? (
              <CtiGlobe
                arcs={globePoints.length ? arcs : NO_ARCS}
                points={globePoints}
                focus={focus}
                autoRotate={autoPan}
                flatPoints={false}
                onPointClick={(p) => {
                  const hit =
                    (p.id && filtered.find((e) => e.id === p.id)) || filtered.find((e) => e.title === p.label) || null;
                  setSelected(hit);
                }}
              />
            ) : (
              <PulseMap
                markers={globePoints.slice(0, 300).map((p) => ({
                  id: p.id ?? p.label,
                  lat: p.lat,
                  lng: p.lng,
                  severity: p.severity === 'info' ? 'low' : p.severity,
                  kind: p.kind ?? 'other',
                  title: p.label,
                  description: p.description,
                  source: p.source,
                }))}
                focus={focus}
                onMarkerClick={(m) =>
                  setSelected(filtered.find((e) => e.id === m.id) ?? filtered.find((e) => e.title === m.title) ?? null)
                }
              />
            )}
          </Suspense>
        </div>

        {/* Left rail — source-aware feed */}
        <aside className="relative z-10 pointer-events-none w-full md:w-[360px] shrink-0 p-3">
          <div className="pointer-events-auto h-full overflow-hidden rounded-2xl border border-line-1 bg-surface-100/95 dark:bg-[#0b101b]/95 backdrop-blur flex flex-col">
            <div className="px-4 pt-3 pb-2 border-b border-line-1">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-heading">Situation feed</h2>
                <span className="text-[11px] text-muted">{filtered.length.toLocaleString()} in scope</span>
              </div>
              <p className="text-[10px] text-muted mt-0.5">Corroborated across surfaces where titles match.</p>
            </div>
            <div className="flex gap-1 px-3 pt-2 border-b border-line-1">
              {(
                [
                  ['feed', 'Feed'],
                  ['brief', 'Brief'],
                  ['insights', 'Insights'],
                  ['exploited', 'Exploited'],
                ] as const
              ).map(([id, label]) => (
                <button
                  key={id}
                  onClick={() => setFeedTab(id)}
                  aria-pressed={feedTab === id}
                  className={`px-2 py-1.5 text-[11px] font-medium border-b-2 ${
                    feedTab === id ? 'border-cyan-500 text-heading' : 'border-transparent text-muted hover:text-heading'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
            <div className="grid grid-cols-3 gap-1.5 px-3 pt-2.5">
              {(
                [
                  ['harm', 'Confirmed harm', signalLanes.harm],
                  ['exploited', 'Exploited / CVE', signalLanes.exploited],
                  ['trending', 'Trending', signalLanes.trending],
                ] as const
              ).map(([key, label, count]) => {
                const active = signalLane === key;
                return (
                  <button
                    key={key}
                    onClick={() => setSignalLane(active ? 'all' : key)}
                    aria-pressed={active}
                    className={`rounded-control border px-2 py-1.5 text-left transition-colors ${
                      active ? 'border-cyan-500/50 bg-cyan-500/10' : 'border-line-1 hover:border-cyan-400'
                    }`}
                  >
                    <span className="block text-sm font-semibold text-heading">{count.toLocaleString()}</span>
                    <span className="block text-[9px] text-muted">{label}</span>
                  </button>
                );
              })}
            </div>
            <div className="flex gap-1 px-3 py-2 overflow-x-auto border-b border-line-1">
              {(
                [
                  ['all', 'All'],
                  ['pulse', 'Live'],
                  ['ghm', 'Breaches'],
                  ['cyberview', 'Verified'],
                ] as const
              ).map(([id, label]) => (
                <button key={id} onClick={() => setLens(id)} className={`${pill(lens === id)} whitespace-nowrap`}>
                  {label}
                </button>
              ))}
            </div>
            {feedTab !== 'feed' && (
              <div className="flex-1 overflow-y-auto p-3 space-y-4">
                {feedTab === 'brief' && (
                  <>
                    <div>
                      <p className="text-[10px] font-mono uppercase tracking-wider text-muted">
                        CyberView brief · {cyberDocs?.brief?.date ?? '—'}
                      </p>
                      <h3 className="text-sm font-semibold text-heading mt-1">
                        {cyberDocs?.brief?.headline ?? 'Brief unavailable'}
                      </h3>
                      <p className="text-xs text-muted mt-1.5">{cyberDocs?.brief?.plainSummary}</p>
                    </div>
                    {(cyberDocs?.brief?.items ?? []).map((item, i) => (
                      <button
                        key={`${item.eventId}-${i}`}
                        onClick={() => {
                          const hit = allEvents.find((e) => e.id === `c:${item.eventId}`);
                          if (hit) setSelected(hit);
                        }}
                        className="w-full rounded-card border border-line-1 bg-surface-100 p-3 text-left hover:border-cyan-400"
                      >
                        <p className="text-xs font-semibold text-heading">{item.title}</p>
                        {item.why && <p className="text-[11px] text-muted mt-1 line-clamp-3">{item.why}</p>}
                        {item.action && (
                          <p className="text-[11px] text-emerald-700 dark:text-emerald-300 mt-1.5">
                            <strong>Do:</strong> {item.action}
                          </p>
                        )}
                      </button>
                    ))}
                  </>
                )}
                {feedTab === 'insights' && (
                  <>
                    <p className="text-xs text-muted">{cyberDocs?.insights?.summary}</p>
                    {(cyberDocs?.insights?.patterns ?? []).map((p, i) => (
                      <div key={p.id ?? i} className="rounded-card border border-line-1 bg-surface-100 p-3">
                        <div className="flex items-center gap-2">
                          <span className="text-[10px] font-mono uppercase text-muted">
                            {p.kind} · confidence {p.confidence}
                          </span>
                        </div>
                        <p className="text-xs font-semibold text-heading mt-1">{p.title}</p>
                        {p.caveat && <p className="text-[11px] text-amber-600 dark:text-amber-400 mt-1">{p.caveat}</p>}
                        <div className="flex flex-wrap gap-1 mt-2">
                          {(p.eventIds ?? []).slice(0, 5).map((id) => (
                            <button
                              key={id}
                              onClick={() => {
                                const hit = allEvents.find((e) => e.id === `c:${id}`);
                                if (hit) setSelected(hit);
                              }}
                              className="rounded-control border border-line-1 px-2 py-0.5 font-mono text-[10px] text-accent-text hover:border-cyan-400"
                            >
                              {id.slice(0, 28)}
                            </button>
                          ))}
                        </div>
                      </div>
                    ))}
                  </>
                )}
                {feedTab === 'exploited' &&
                  (cyberDocs?.kev ?? []).map((k) => (
                    <a
                      key={k.cve}
                      href={`/threatintel/cve/${encodeURIComponent(k.cve ?? '')}`}
                      className="block rounded-card border border-line-1 bg-surface-100 p-3 hover:border-rose-400"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-xs text-rose-600 dark:text-rose-300">{k.cve}</span>
                        <span className="text-[10px] text-muted">KEV {k.added ?? ''}</span>
                      </div>
                      <p className="text-xs text-heading mt-1 line-clamp-2">{k.name}</p>
                      <p className="text-[10px] text-muted mt-1">
                        {k.due ? `due ${k.due}` : ''} {k.cvss ? `· CVSS ${k.cvss}` : ''}{' '}
                        {k.ransomware ? '· ransomware use' : ''}
                      </p>
                    </a>
                  ))}
              </div>
            )}
            {feedTab === 'feed' && (
              <div className="flex-1 overflow-y-auto divide-y divide-line-1">
                {laneEvents.slice(0, 120).map((e) => (
                  <button
                    key={e.id}
                    onClick={() => setSelected(e)}
                    className={`w-full text-left px-4 py-3 hover:bg-surface-200 transition-colors ${selected?.id === e.id ? 'bg-cyan-500/5' : ''}`}
                  >
                    <div className="flex items-start gap-2">
                      <span
                        className="mt-1.5 w-2 h-2 rounded-full shrink-0"
                        style={{ background: severityColor(e.severity) }}
                      />
                      <div className="min-w-0 flex-1">
                        <p className="text-xs text-heading leading-snug line-clamp-2">{e.title}</p>
                        <p className="text-[10px] text-muted mt-1 truncate">{e.detail}</p>
                        <div className="flex flex-wrap items-center gap-1.5 mt-1.5">
                          <span className="text-[10px] px-1.5 py-0.5 rounded border border-line-1 text-muted">
                            {e.surface}
                          </span>
                          <span className="text-[10px] text-muted">{timeAgo(e.ts)} ago</span>
                          {e.corroborated > 1 && (
                            <span className="text-[10px] text-cyan-500">corroborated ×{e.corroborated}</span>
                          )}
                          {e.kev && <span className="text-[10px] text-rose-400">0-DAY</span>}
                          {e.cves[0] && <span className="text-[10px] font-mono text-muted">{e.cves[0]}</span>}
                        </div>
                      </div>
                    </div>
                  </button>
                ))}
                {laneEvents.length === 0 && !loading && (
                  <div className="p-4 text-sm text-muted">
                    <p>Nothing in this window.</p>
                    <button
                      onClick={() => {
                        setWindowId('all');
                        setQuery('');
                        setKinds(new Set());
                        setSeverities(new Set(SEVERITIES));
                        setCategories(new Set());
                        setStatuses(new Set());
                        setLens('all');
                        setSignalLane('all');
                      }}
                      className="mt-1 text-xs text-accent-text hover:underline"
                    >
                      Clear all filters
                    </button>
                  </div>
                )}
              </div>
            )}
          </div>
        </aside>

        {/* Detail is a popup opened on point click; no permanent empty rail. */}
      </div>

      {/* ── Bottom dock: day strip + patch layer ────────────────────────── */}
      <div className="fixed bottom-0 left-0 right-0 z-20 border-t border-line-1 bg-surface-100/97 dark:bg-[#0b101b]/97 backdrop-blur px-4 py-2">
        <div className="flex items-center gap-4 overflow-x-auto">
          <div className="shrink-0 flex items-center gap-2 text-[11px] text-muted">
            <Activity size={13} className="text-cyan-500" />
            <span>Events / day</span>
          </div>
          <div className="flex items-end gap-1 shrink-0">
            {stats.byDay.slice(-14).map((d) => (
              <div key={d.date} title={`${d.date}: ${d.count}`} className="w-6 flex flex-col items-center gap-1">
                <div
                  className="w-full rounded-t bg-cyan-500/60"
                  style={{ height: `${Math.max(3, Math.min(40, d.count * 2))}px` }}
                />
                <span className="text-[9px] text-muted">{d.date.slice(8)}</span>
              </div>
            ))}
            {stats.byDay.length === 0 && (
              <span className="text-xs text-muted">No dated events in this window. Try All.</span>
            )}
          </div>
          <div className="h-10 w-px bg-line-1 shrink-0" />
          <div className="shrink-0 flex items-center gap-2 text-[11px] text-muted">
            <ShieldCheck size={13} className="text-amber-500" />
            <span>Patch now</span>
          </div>
          {patches.slice(0, 4).map((p) => (
            <a
              key={p.key}
              href={p.url}
              target="_blank"
              rel="noreferrer"
              className="shrink-0 max-w-[260px] rounded-lg border border-amber-500/30 bg-amber-500/5 px-3 py-1.5 hover:border-amber-400"
            >
              <p className="text-[11px] text-heading truncate">{p.title || `${p.vendor} ${p.product}`}</p>
              <p className="text-[10px] text-muted truncate">
                {p.who} · {p.fix}
              </p>
            </a>
          ))}
          {patches.length === 0 && (
            <span className="text-xs text-muted">Patch mirror unavailable. Check after the next sync.</span>
          )}
        </div>
      </div>

      {/* ── Modals ──────────────────────────────────────────────────────── */}
      <UnifiedPointPopup
        event={selected}
        detail={detail}
        onClose={() => setSelected(null)}
        onAnalyze={(e) => setAnalysisFor(e)}
      />

      <Modal open={briefOpen} onClose={() => setBriefOpen(false)} title="Daily brief — unified globe" size="lg">
        <AiSummaryCard
          surface="PANOPTICON Globe"
          items={briefItems}
          dayKey={generatedAt?.slice(0, 10)}
          requireAdmin={false}
          autoFetch={false}
        />
      </Modal>

      <Modal open={helpOpen} onClose={() => setHelpOpen(false)} title="Keyboard shortcuts" size="sm">
        <ul className="space-y-2 text-sm">
          {[
            ['/ or ⌘K', 'Focus the search box'],
            ['1 / 2', 'Switch between 3D globe and 2D map'],
            ['F', 'Toggle fullscreen'],
            ['R', 'Refresh the live feed'],
            ['Esc', 'Close panels and clear the selection'],
            ['?', 'Show this shortcut list'],
          ].map(([key, label]) => (
            <li key={key} className="flex items-center justify-between gap-4 border-b border-line-1 pb-2">
              <span className="text-muted">{label}</span>
              <kbd className="rounded-control border border-line-1 bg-surface-200 px-2 py-0.5 font-mono text-xs text-heading">
                {key}
              </kbd>
            </li>
          ))}
        </ul>
      </Modal>

      <Modal open={agentsOpen} onClose={() => setAgentsOpen(false)} title="For agents" size="md">
        <p className="text-sm text-muted">
          This globe is readable by agents. The platform exposes a read-only MCP server, an
          <code className="font-mono text-xs mx-1">llms.txt</code> and plain-text runbooks. Every record links to its
          original source; analysis is opt-in and never runs automatically.
        </p>
        <div className="mt-4 flex flex-wrap gap-2">
          <a
            href="/api/mcp"
            className="text-xs px-3 py-2 rounded-lg border border-line-1 text-heading hover:border-cyan-400"
          >
            MCP server ↗
          </a>
          <a
            href="/llms.txt"
            target="_blank"
            rel="noreferrer"
            className="text-xs px-3 py-2 rounded-lg border border-line-1 text-heading hover:border-cyan-400"
          >
            llms.txt ↗
          </a>
          <a
            href="/dfir/agent-suite"
            className="text-xs px-3 py-2 rounded-lg border border-line-1 text-heading hover:border-cyan-400"
          >
            Agent suite ↗
          </a>
        </div>
      </Modal>

      <Modal open={affectedOpen} onClose={() => setAffectedOpen(false)} title="Am I affected?" size="lg">
        <p className="text-sm text-muted">
          Your stack stays in this browser. Nothing is uploaded. Matching runs against the currently visible events.
        </p>
        <div className="flex gap-2 my-3">
          <input
            value={stackInput}
            onChange={(e) => setStackInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') addStack();
            }}
            placeholder="Add a vendor or product…"
            aria-label="Add to stack"
            className="flex-1 px-3 py-2 rounded-control text-sm bg-input-200 border border-line-input text-heading"
          />
          <button onClick={addStack} className="px-4 py-2 rounded-control text-sm bg-brand-600 text-on-fill">
            Add
          </button>
        </div>
        <div className="flex flex-wrap gap-2">
          {stack.map((s) => (
            <button
              key={s}
              onClick={() =>
                setStack((prev) => {
                  const next = prev.filter((v) => v !== s);
                  localStorage.setItem('panopticon:globe:stack', JSON.stringify(next));
                  return next;
                })
              }
              className="text-xs px-2 py-1 rounded-full border border-line-1 text-muted"
            >
              {s} ×
            </button>
          ))}
          {stack.length === 0 && <span className="text-xs text-muted">No stack entries yet.</span>}
        </div>
        <div className="mt-4 max-h-64 overflow-y-auto divide-y divide-line-1">
          {affectedEvents.slice(0, 40).map((e) => (
            <button
              key={e.id}
              onClick={() => {
                setSelected(e);
                setAffectedOpen(false);
              }}
              className="w-full text-left py-2 text-xs text-heading hover:text-brand-500"
            >
              <span
                className="inline-block w-2 h-2 rounded-full mr-2"
                style={{ background: severityColor(e.severity) }}
              />
              {e.title}
            </button>
          ))}
          {stack.length > 0 && affectedEvents.length === 0 && (
            <p className="py-3 text-xs text-emerald-500">
              No matches in the current window. This is not proof you are safe.
            </p>
          )}
        </div>
      </Modal>

      {analysisFor && (
        <ThreatAnalysisPanel
          type="event"
          title={analysisFor.title}
          description={analysisFor.detail}
          country={analysisFor.country}
          kind={analysisFor.kind ?? analysisFor.category}
          severity={analysisFor.severity}
          source={analysisFor.url}
          onClose={() => setAnalysisFor(null)}
        />
      )}

      {error && (
        <div className="fixed bottom-20 left-1/2 -translate-x-1/2 z-30 flex items-center gap-3 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-2 text-xs text-rose-600 dark:text-rose-300">
          <AlertTriangle size={14} /> {error}
          <button onClick={() => void refetch()} className="underline">
            retry
          </button>
        </div>
      )}
    </div>
  );
}

function RailCell({
  label,
  value,
  sub,
  children,
}: {
  label: string;
  value: string;
  sub: string;
  children?: JSX.Element;
}): JSX.Element {
  return (
    <div className="px-3 py-2 min-w-[110px]">
      <p className="text-[10px] uppercase tracking-wider text-muted">{label}</p>
      <div className="flex items-end justify-between gap-2">
        <div>
          <p className="text-lg font-semibold text-heading leading-tight">{value}</p>
          <p className="text-[10px] text-muted truncate">{sub}</p>
        </div>
        {children}
      </div>
    </div>
  );
}

function FilterGroup({ label, children }: { label: string; children: JSX.Element[] }): JSX.Element {
  return (
    <div>
      <p className="text-[10px] uppercase tracking-wider text-muted mb-1.5">{label}</p>
      <div className="flex flex-wrap gap-1.5">{children}</div>
    </div>
  );
}

function MapFallback(): JSX.Element {
  return (
    <div className="h-full w-full flex flex-col items-center justify-center gap-2 text-muted">
      <RefreshCw size={24} className="animate-spin text-cyan-500" />
      <span className="text-xs">Loading globe…</span>
    </div>
  );
}
