import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState, type JSX } from 'react';
import { createPortal } from 'react-dom';
import { PageMeta } from '../../components/PageMeta';
import { Sparkline } from '../../components/threatintel/Sparkline';
import { AiSummaryCard } from '../../components/intel/AiSummaryCard';
import { UnifiedPointPopup } from '../../components/threatintel/UnifiedPointPopup';
import { ThreatAnalysisPanel } from '../../components/threatintel/ThreatAnalysisPanel';
import { Modal } from '../../components/ui/Modal';
import { useDataFetch } from '../../hooks/useDataFetch';
import { sanitizeUrl } from '../../lib/sanitize-url';
import { synthesizeArcs, type CtiPoint } from '../../components/threatintel/cti/geo';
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

/**
 * Severity dots and meter bars resolve through the canonical --color-severity-*
 * ramp, not raw hex. The four UnifiedSeverity steps deliberately omit `info`;
 * an unknown upstream value is already normalised to `low` by mergeUnified.
 */
const SEVERITY_DOT: Record<UnifiedSeverity, string> = {
  critical: 'bg-severity-critical',
  high: 'bg-severity-high',
  medium: 'bg-severity-medium',
  low: 'bg-severity-low',
};

/** 44px touch targets on phones, compact controls on pointer devices. */
const pill = (on: boolean): string =>
  `inline-flex h-11 min-w-11 shrink-0 items-center justify-center whitespace-nowrap rounded-control px-3 text-xs font-medium transition-colors md:h-auto md:min-w-0 ${
    on ? 'border-brand-600 bg-brand-600 text-on-fill' : 'border-line-1 text-muted hover:border-brand-400'
  }`;

function timeAgo(ts: number): string {
  if (!ts) return '—';
  // Several mirrors publish date-granular timestamps (for example GHM rows at
  // noon GMT), so a same-day event can sit a few hours in the future. Calling
  // that "0s ago" misreads as a live event; "today" is the honest label.
  if (ts > Date.now()) return 'today';
  const s = Math.round((Date.now() - ts) / 1000);
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m`;
  if (s < 86400) return `${Math.floor(s / 3600)}h`;
  return `${Math.floor(s / 86400)}d`;
}

/** `timeAgo` already says "today" for future-dated rows, so appending "ago"
 *  blindly produced "today ago". This keeps the suffix honest. */
function agoLabel(ts: number): string {
  if (!ts) return 'unknown';
  if (ts > Date.now()) return 'today';
  return `${timeAgo(ts)} ago`;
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
  const { data: cyberManifest } = useDataFetch<{ generatedAt?: string; upstream?: { builtAt?: string } }>({
    url: '/data/cyberview/manifest.json',
    ttl: 600_000,
  });

  const [mapMode, setMapMode] = useState<'3d' | '2d'>('3d');
  const [feedSheetOpen, setFeedSheetOpen] = useState(false);
  // AppShell animates every page with a transform, which makes `position: fixed`
  // resolve against that wrapper instead of the viewport. On phones the feed
  // sheet is portalled to <body> so its bottom offset is viewport-relative.
  const [isPhone, setIsPhone] = useState(false);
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

  // Phones get a smaller point set: 700 WebGL points plus 40 animated arcs is
  // the desktop budget, and it costs battery and frame time on a handset.
  const pointLimit = isPhone ? 260 : 700;
  const globePoints: CtiPoint[] = useMemo(
    () =>
      laneEvents.slice(0, pointLimit).map((e) => ({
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
    [laneEvents, pointLimit]
  );

  const arcs = useMemo(() => synthesizeArcs(globePoints.slice(0, isPhone ? 16 : 40)), [globePoints, isPhone]);
  // Stable identity: CtiGlobe re-runs its 1.5s camera animation whenever
  // `focus` changes, and a fresh object per render restarted it constantly.
  const focus = useMemo(() => (selected ? { lat: selected.lat, lng: selected.lng } : null), [selected]);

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
  // Summaries and "am I affected?" both describe what is actually on screen,
  // which is the lane-filtered set, not the broader pre-lane filter result.
  const briefItems = useMemo(
    () => laneEvents.slice(0, 50).map((e) => ({ title: e.title, body: e.detail, source: e.url })),
    [laneEvents]
  );
  const affectedEvents = useMemo(
    () => laneEvents.filter((e) => stack.some((s) => `${e.title} ${e.detail}`.toLowerCase().includes(s.toLowerCase()))),
    [laneEvents, stack]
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

  // localStorage throws in private mode / when storage is blocked; a failed
  // persistence must never break the in-memory interaction.
  const persistStack = (next: string[]) => {
    setStack(next);
    try {
      localStorage.setItem('panopticon:globe:stack', JSON.stringify(next));
    } catch {
      /* storage unavailable */
    }
  };

  const addStack = () => {
    const v = stackInput.trim();
    // Matching is case-insensitive, so dedupe that way too (Microsoft/microsoft).
    if (!v || stack.some((s) => s.toLowerCase() === v.toLowerCase())) return;
    persistStack([...stack, v]);
    setStackInput('');
  };

  /** One CSV cell: always quoted, embedded quotes doubled, and a leading
   *  formula character neutralised so a hostile title cannot execute in a
   *  spreadsheet. */
  const csvCell = (value: unknown): string => {
    let s = String(value ?? '');
    if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
    return `"${s.replace(/"/g, '""')}"`;
  };

  const exportCsv = useCallback(() => {
    const head = ['id', 'surface', 'category', 'severity', 'date', 'country', 'title', 'source', 'url']
      .map(csvCell)
      .join(',');
    const rows = laneEvents.map((e) =>
      [e.id, e.surface, e.category, e.severity, e.timestamp, e.country ?? '', e.title, e.source, e.url ?? '']
        .map(csvCell)
        .join(',')
    );
    const url = URL.createObjectURL(new Blob([[head, ...rows].join('\n')], { type: 'text/csv' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = `panopticon-globe-${new Date().toISOString().slice(0, 10)}.csv`;
    // Safari only follows a click on an anchor that is in the document.
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }, [laneEvents]);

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
      } else if (ev.key === '?') setHelpOpen(true);
      // Single-letter actions must not fire while a dialog covers the page.
      else if (briefOpen || agentsOpen || affectedOpen || helpOpen || analysisFor !== null) return;
      else if (ev.key === '1') setMapMode('3d');
      else if (ev.key === '2') setMapMode('2d');
      else if (ev.key.toLowerCase() === 'f') toggleFullscreen();
      else if (ev.key.toLowerCase() === 'r') refetch();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [refetch, toggleFullscreen, briefOpen, agentsOpen, affectedOpen, helpOpen, analysisFor]);

  useEffect(() => {
    const mq = window.matchMedia('(max-width: 767px)');
    const sync = () => setIsPhone(mq.matches);
    sync();
    mq.addEventListener('change', sync);
    return () => mq.removeEventListener('change', sync);
  }, []);

  // A blocked or low-power GPU should land on the 2D SVG map, not on a dead
  // "Globe Unavailable" panel. Probe once before the lazy WebGL chunk loads.
  useEffect(() => {
    try {
      const canvas = document.createElement('canvas');
      if (!canvas.getContext('webgl2') && !canvas.getContext('webgl')) setMapMode('2d');
    } catch {
      setMapMode('2d');
    }
  }, []);

  const generatedAt = pulseData?.generated_at ?? ghmIncidents?.generatedAt ?? null;
  const pulseAgeMs = pulseData?.generated_at ? Date.now() - Date.parse(pulseData.generated_at) : null;
  // The rail said "Live" whenever the request succeeded, even for a feed last
  // built hours ago. 15 min is beyond the 120s WS build cadence with slack.
  const pulseStale = pulseAgeMs !== null && pulseAgeMs > 15 * 60_000;
  const patches = ghmPatches?.patches ?? [];
  const newestEventTs = allEvents.reduce((m, e) => Math.max(m, e.ts), 0);
  const mirrorAgeH = newestEventTs ? (Date.now() - newestEventTs) / 3600_000 : 0;
  // Per-surface freshness, so a stale mirror is visible even while the live
  // Pulse stream is current (the header age alone hid exactly that failure).
  const pulseAge = pulseData?.generated_at ? timeAgo(Date.parse(pulseData.generated_at)) : '—';
  const ghmAgeTs = ghmIncidents?.generatedAt ? Date.parse(ghmIncidents.generatedAt) : 0;
  const ghmAgeH = ghmAgeTs ? (Date.now() - ghmAgeTs) / 3600_000 : 0;
  const cyberAgeTs = cyberManifest?.generatedAt ? Date.parse(cyberManifest.generatedAt) : 0;

  return (
    <div ref={shellRef} className="relative flex min-h-dvh w-full flex-col overflow-hidden bg-surface-100">
      <PageMeta
        title="PANOPTICON Globe — unified situation room"
        description="One live globe merging Global Pulse, Global Hack Map and CyberView factual intel."
        section="Threat Intel"
      />

      {/* ── Top HUD ─────────────────────────────────────────────────────── */}
      <header className="relative z-30 shrink-0 border-b border-line-1 bg-surface-100/95 px-3 py-2 backdrop-blur md:px-4 md:py-3">
        <div className="flex items-center gap-x-5 gap-y-2">
          <div className="flex min-w-0 items-center gap-3">
            <div className="rounded-card border border-brand-500/30 bg-brand-500/10 p-2 text-accent-text">
              <Globe2 size={22} />
            </div>
            <div className="min-w-0">
              <h1 className="text-sm font-semibold leading-tight text-heading md:text-base">
                <span className="md:hidden">Globe</span>
                <span className="hidden md:inline">PANOPTICON Globe</span>
              </h1>
              <p className="flex items-center gap-2 text-[11px] text-muted">
                <span
                  className={`inline-block h-1.5 w-1.5 shrink-0 animate-pulse rounded-full ${pulseStale ? 'bg-severity-medium' : 'bg-emerald-500'}`}
                />
                <span className="truncate">
                  Unified situation room ·{' '}
                  {generatedAt
                    ? `${pulseData ? 'stream' : 'mirror'} ${agoLabel(Date.parse(generatedAt))}`
                    : 'connecting…'}
                </span>
                {mirrorAgeH > 48 && (
                  <span className="hidden shrink-0 text-severity-medium lg:inline">
                    · newest source event {agoLabel(newestEventTs)}. Static mirrors may be stale
                  </span>
                )}
              </p>
            </div>
          </div>

          {/* Segmented signal rail: compact summary on phones, four cells on desktop */}
          <div className="hidden min-w-0 flex-1 grid-cols-2 divide-x divide-line-1 overflow-hidden rounded-card border border-line-1 lg:grid lg:grid-cols-4">
            <RailCell label="Events" value={stats.total.toLocaleString()} sub={`${stats.geo} geo-located`}>
              <Sparkline values={sparkValues} width={88} height={22} />
            </RailCell>
            <RailCell
              label="Severity mix"
              value={`${stats.bySeverity.critical + stats.bySeverity.high}`}
              sub="critical + high"
            >
              <div className="mt-1 flex gap-0.5">
                {SEVERITIES.map((s) => (
                  <button
                    key={s}
                    type="button"
                    onClick={() => toggleSeverity(s)}
                    aria-pressed={severities.has(s)}
                    aria-label={`${s}: ${stats.bySeverity[s]}`}
                    className={`h-1.5 rounded-full transition-opacity ${SEVERITY_DOT[s]}`}
                    style={{
                      width: `${Math.max(4, (stats.bySeverity[s] / Math.max(1, stats.total)) * 100)}%`,
                      opacity: severities.has(s) ? 1 : 0.25,
                    }}
                  />
                ))}
              </div>
            </RailCell>
            <RailCell label="Corroboration" value={`${stats.corroborated}`} sub="seen on 2+ surfaces">
              <span className="text-[10px] text-accent-text">
                {stats.bySurface.pulse} live · {stats.bySurface.ghm} breach · {stats.bySurface.cyberview} verified
              </span>
            </RailCell>
            <RailCell
              label="Stream"
              value={loading ? '…' : pulseStale ? 'Stale' : 'Live'}
              sub={`${Object.keys(pulseData?.layers ?? {}).length} layers`}
            >
              <span className="text-[10px] text-muted">
                {mapMode === '3d' ? '3D globe' : '2D map'} · {windowId}
              </span>
            </RailCell>
          </div>

          <div className="ml-auto flex shrink-0 items-center gap-2 lg:hidden">
            <span className="rounded-full border border-line-1 px-2.5 py-1 text-[11px] text-muted">
              <span className="font-semibold text-heading">{stats.total.toLocaleString()}</span> events
            </span>
            <button
              type="button"
              onClick={() => setFeedSheetOpen(true)}
              aria-controls="globe-situation-feed-body"
              aria-expanded={feedSheetOpen}
              className="inline-flex h-11 items-center gap-1.5 rounded-control border border-line-1 px-2.5 text-[11px] text-heading"
            >
              <Layers3 size={13} className="text-accent-text" />
              Feed {filtered.length.toLocaleString()}
            </button>
          </div>
        </div>

        {/* Tool strip: horizontal scroll on touch, inline on pointer devices */}
        <div className="-mx-3 mt-2 flex items-center gap-2 overflow-x-auto px-3 pb-1 md:mx-0 md:overflow-visible md:px-0 md:pb-0">
          <div className="relative shrink-0">
            <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted" />
            <input
              ref={searchRef}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search events, CVEs, victims…  /"
              aria-label="Search unified globe"
              className="h-11 w-56 rounded-control border border-line-input bg-input-200 pl-9 pr-3 text-sm text-heading placeholder:text-muted"
            />
          </div>
          <div className="flex shrink-0 items-center rounded-card border border-line-1 p-0.5">
            {WINDOWS.map((w) => (
              <button
                key={w.id}
                type="button"
                onClick={() => setWindowId(w.id)}
                aria-pressed={windowId === w.id}
                className={pill(windowId === w.id)}
              >
                {w.label}
              </button>
            ))}
          </div>
          <button
            type="button"
            onClick={() => setMapMode((m) => (m === '3d' ? '2d' : '3d'))}
            aria-label={`Switch to ${mapMode === '3d' ? '2D map' : '3D globe'}`}
            className={pill(true)}
          >
            {mapMode === '3d' ? '3D' : '2D'}
          </button>
          <button
            type="button"
            onClick={() => setAutoPan((v) => !v)}
            aria-pressed={autoPan}
            aria-label="Auto-pan"
            className={pill(autoPan)}
          >
            <Activity size={13} />
          </button>
          <button
            type="button"
            onClick={() => setLayersOpen((v) => !v)}
            aria-pressed={layersOpen}
            aria-label="Filters"
            aria-controls="globe-filter-tray"
            className={pill(layersOpen)}
          >
            <Layers3 size={13} />
          </button>
          <button
            type="button"
            onClick={() => setHelpOpen(true)}
            aria-label="Keyboard shortcuts"
            className={pill(false)}
          >
            <Keyboard size={13} />
          </button>
          <button type="button" onClick={() => setBriefOpen(true)} aria-label="Daily brief" className={pill(false)}>
            <Sparkles size={13} />
          </button>
          <button type="button" onClick={() => setAgentsOpen(true)} aria-label="For agents" className={pill(false)}>
            <Bot size={13} />
          </button>
          <button
            type="button"
            onClick={() => setAffectedOpen(true)}
            aria-label="Am I affected?"
            className={pill(false)}
          >
            <Crosshair size={13} />
          </button>
          <button type="button" onClick={() => void refetch()} aria-label="Refresh feed" className={pill(false)}>
            <RefreshCw size={13} />
          </button>
          <button type="button" onClick={exportCsv} aria-label="Export CSV" className={pill(false)}>
            <Download size={13} />
          </button>
          <button type="button" onClick={toggleFullscreen} aria-label="Toggle fullscreen" className={pill(false)}>
            <Maximize2 size={13} />
          </button>
          <a href="/threatintel/catalog" aria-label="Browse all surfaces" className={pill(false)}>
            <ArrowUpRight size={13} />
          </a>
        </div>
      </header>

      {/* ── Filter tray ─────────────────────────────────────────────────── */}
      {layersOpen && (
        <div
          id="globe-filter-tray"
          className="relative z-20 flex shrink-0 flex-wrap gap-x-6 gap-y-3 border-b border-line-1 bg-surface-100 px-4 py-3"
        >
          <FilterGroup label="Surfaces">
            {(
              [
                ['all', 'All'],
                ['pulse', 'Live (Pulse)'],
                ['ghm', 'Breaches (GHM)'],
                ['cyberview', 'Verified (CyberView)'],
              ] as const
            ).map(([id, label]) => (
              <button key={id} onClick={() => setLens(id)} aria-pressed={lens === id} className={pill(lens === id)}>
                {label}
              </button>
            ))}
          </FilterGroup>
          <FilterGroup label="Kind">
            {QUICK_KINDS.map((k) => (
              <button key={k} onClick={() => toggleKind(k)} aria-pressed={kinds.has(k)} className={pill(kinds.has(k))}>
                {k.replace('_', ' ')}
              </button>
            ))}
          </FilterGroup>
          <FilterGroup label="Status">
            {['confirmed', 'reported', 'claimed', 'disputed'].map((s) => (
              <button
                key={s}
                onClick={() => toggleStatus(s)}
                aria-pressed={statuses.has(s)}
                className={pill(statuses.has(s))}
              >
                {s}
              </button>
            ))}
          </FilterGroup>
          <FilterGroup label="Category">
            {CATEGORIES.map((c) => (
              <button
                key={c}
                onClick={() => toggleCategory(c)}
                aria-pressed={categories.has(c)}
                className={pill(categories.has(c))}
              >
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
      <div className="relative flex min-h-0 flex-1">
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
                markers={globePoints.slice(0, isPhone ? 160 : 300).map((p) => ({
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

        {/* Source-aware feed: overlay rail on desktop, bottom sheet on phones.
            Absolute on desktop so the feed's natural content height can never
            inflate the stage (and with it the WebGL canvas) beyond the viewport. */}
        <ViewportPortal enabled={isPhone}>
          <aside
            id="globe-situation-feed"
            className={`pointer-events-none fixed inset-x-0 bottom-[calc(3.5rem+env(safe-area-inset-bottom))] z-40 flex h-[76dvh] max-h-[80dvh] flex-col rounded-t-card transition-transform duration-200 ease-out md:absolute md:inset-y-0 md:left-0 md:z-10 md:h-auto md:max-h-none md:w-[360px] md:shrink-0 md:p-3 ${
              feedSheetOpen ? 'translate-y-0' : 'translate-y-[calc(100%-3.25rem)] md:translate-y-0'
            }`}
          >
            <button
              type="button"
              onClick={() => setFeedSheetOpen((v) => !v)}
              aria-expanded={feedSheetOpen}
              aria-controls="globe-situation-feed-body"
              className="pointer-events-auto flex h-13 shrink-0 flex-col items-center justify-center gap-1 rounded-t-card border border-b-0 border-line-1 bg-surface-100 text-xs font-semibold text-heading md:hidden"
            >
              <span className="h-1 w-10 rounded-full bg-line-3" aria-hidden="true" />
              <span>Situation feed · {filtered.length.toLocaleString()}</span>
            </button>
            <div
              id="globe-situation-feed-body"
              inert={isPhone && !feedSheetOpen}
              className="pointer-events-auto flex min-h-0 flex-1 flex-col overflow-hidden rounded-t-card border border-line-1 bg-surface-100/95 backdrop-blur md:h-full md:rounded-card"
            >
              <div className="px-4 pt-3 pb-2 border-b border-line-1">
                <div className="flex items-center justify-between">
                  <h2 className="text-sm font-semibold text-heading">Situation feed</h2>
                  <span className="text-[11px] text-muted">{filtered.length.toLocaleString()} in scope</span>
                </div>
                <p className="mt-0.5 text-[10px] text-muted">
                  Pulse {pulseAge} · Breaches {ghmAgeTs ? timeAgo(ghmAgeTs) : '—'} · Verified{' '}
                  {cyberAgeTs ? timeAgo(cyberAgeTs) : '—'}
                  {ghmAgeH > 48 && <span className="text-severity-medium"> · breach mirror stale</span>}
                </p>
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
                    className={`min-h-11 px-2 py-1.5 text-[11px] font-medium border-b-2 md:min-h-0 ${
                      feedTab === id
                        ? 'border-brand-500 text-heading'
                        : 'border-transparent text-muted hover:text-heading'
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
                      className={`min-h-11 rounded-control border px-2 py-1.5 text-left transition-colors md:min-h-0 ${
                        active ? 'border-brand-500/50 bg-brand-500/10' : 'border-line-1 hover:border-brand-400'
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
                  <button
                    key={id}
                    onClick={() => setLens(id)}
                    aria-pressed={lens === id}
                    className={`${pill(lens === id)} whitespace-nowrap`}
                  >
                    {label}
                  </button>
                ))}
              </div>
              {feedTab !== 'feed' && (
                <div className="min-h-0 flex-1 overflow-y-auto p-3 space-y-4">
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
                          className="w-full rounded-card border border-line-1 bg-surface-100 p-3 text-left hover:border-brand-400"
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
                          {p.caveat && <p className="text-[11px] text-severity-medium mt-1">{p.caveat}</p>}
                          <div className="flex flex-wrap gap-1 mt-2">
                            {(p.eventIds ?? []).slice(0, 5).map((id) => (
                              <button
                                key={id}
                                onClick={() => {
                                  const hit = allEvents.find((e) => e.id === `c:${id}`);
                                  if (hit) setSelected(hit);
                                }}
                                className="rounded-control border border-line-1 px-2 py-0.5 font-mono text-[10px] text-accent-text hover:border-brand-400"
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
                        className="block rounded-card border border-line-1 bg-surface-100 p-3 hover:border-severity-critical"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-xs text-severity-critical">{k.cve}</span>
                          <span className="text-[10px] text-muted">KEV {k.added ?? ''}</span>
                        </div>
                        <p className="text-xs text-heading mt-1 line-clamp-2">{k.name}</p>
                        <p className="text-[10px] text-muted mt-1">
                          {k.due ? `due ${k.due}` : ''} {k.cvss ? `· CVSS ${k.cvss}` : ''}{' '}
                          {k.ransomware ? '· ransomware use' : ''}
                        </p>
                      </a>
                    ))}
                  {feedTab === 'exploited' && (cyberDocs?.kev ?? []).length === 0 && (
                    <p className="text-xs text-muted">No exploited-CVE brief entries are mirrored yet.</p>
                  )}
                </div>
              )}
              {feedTab === 'feed' && (
                <div className="min-h-0 flex-1 overflow-y-auto divide-y divide-line-1">
                  {laneEvents.slice(0, 120).map((e) => (
                    <button
                      key={e.id}
                      onClick={() => setSelected(e)}
                      className={`w-full text-left px-4 py-3 hover:bg-surface-200 transition-colors ${selected?.id === e.id ? 'bg-brand-500/5' : ''}`}
                    >
                      <div className="flex items-start gap-2">
                        <span
                          className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${SEVERITY_DOT[e.severity]}`}
                          aria-hidden="true"
                        />
                        <div className="min-w-0 flex-1">
                          <p className="text-xs text-heading leading-snug line-clamp-2">{e.title}</p>
                          <p className="text-[10px] text-muted mt-1 truncate">{e.detail}</p>
                          <div className="flex flex-wrap items-center gap-1.5 mt-1.5">
                            <span className="text-[10px] px-1.5 py-0.5 rounded border border-line-1 text-muted">
                              {e.surface}
                            </span>
                            <span className="text-[10px] text-muted">{agoLabel(e.ts)}</span>
                            {e.corroborated > 1 && (
                              <span className="text-[10px] text-accent-text">corroborated ×{e.corroborated}</span>
                            )}
                            {e.kev && <span className="text-[10px] text-severity-critical">0-DAY</span>}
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
                  {laneEvents.length > 120 && (
                    <p className="px-4 py-2 text-[10px] text-muted">
                      Showing the newest 120 of {laneEvents.length.toLocaleString()} in scope.
                    </p>
                  )}
                </div>
              )}
              {/* The desktop dock is a bottom bar; on phones the same patch data
                lives in the sheet footer so the map stays full-height. */}
              {patches.length > 0 && (
                <div className="shrink-0 border-t border-line-1 px-3 py-2 md:hidden">
                  <p className="mb-1.5 flex items-center gap-2 text-[11px] text-muted">
                    <ShieldCheck size={13} className="text-severity-medium" /> Patch now
                  </p>
                  <div className="flex gap-2 overflow-x-auto">
                    {patches.slice(0, 4).map((p) => (
                      <a
                        key={p.key}
                        href={sanitizeUrl(p.url)}
                        target="_blank"
                        rel="noreferrer"
                        className="min-w-[200px] shrink-0 rounded-card border border-line-1 bg-surface-200 px-3 py-2"
                      >
                        <p className="truncate text-[11px] text-heading">{p.title || `${p.vendor} ${p.product}`}</p>
                        <p className="truncate text-[10px] text-muted">
                          {p.who} · {p.fix}
                        </p>
                      </a>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </aside>
        </ViewportPortal>

        {/* Detail is a popup opened on point click; no permanent empty rail. */}
      </div>

      {/* ── Bottom dock: day strip + patch layer ────────────────────────── */}
      <div className="hidden shrink-0 border-t border-line-1 bg-surface-100/95 px-4 py-2 backdrop-blur md:block">
        <div className="flex items-center gap-4 overflow-x-auto">
          <div className="shrink-0 flex items-center gap-2 text-[11px] text-muted">
            <Activity size={13} className="text-accent-text" />
            <span>Events / day</span>
          </div>
          <div className="flex items-end gap-1 shrink-0">
            {stats.byDay.slice(-14).map((d) => (
              <div key={d.date} title={`${d.date}: ${d.count}`} className="w-6 flex flex-col items-center gap-1">
                <div
                  className="w-full rounded-t bg-brand-500/60"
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
            <ShieldCheck size={13} className="text-severity-medium" />
            <span>Patch now</span>
          </div>
          {patches.slice(0, 4).map((p) => (
            <a
              key={p.key}
              href={sanitizeUrl(p.url)}
              target="_blank"
              rel="noreferrer"
              className="max-w-[260px] shrink-0 rounded-card border border-line-1 bg-surface-200 px-3 py-1.5 hover:border-severity-medium"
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
            className="text-xs px-3 py-2 rounded-lg border border-line-1 text-heading hover:border-brand-400"
          >
            MCP server ↗
          </a>
          <a
            href="/llms.txt"
            target="_blank"
            rel="noreferrer"
            className="text-xs px-3 py-2 rounded-lg border border-line-1 text-heading hover:border-brand-400"
          >
            llms.txt ↗
          </a>
          <a
            href="/dfir/agent-suite"
            className="text-xs px-3 py-2 rounded-lg border border-line-1 text-heading hover:border-brand-400"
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
              onClick={() => persistStack(stack.filter((v) => v !== s))}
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
                className={`mr-2 inline-block h-2 w-2 rounded-full ${SEVERITY_DOT[e.severity]}`}
                aria-hidden="true"
              />
              {e.title}
            </button>
          ))}
          {stack.length > 0 && affectedEvents.length === 0 && (
            <p className="py-3 text-xs text-muted">No matches in the current window. This is not proof you are safe.</p>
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
        <div className="fixed bottom-20 left-1/2 z-30 flex -translate-x-1/2 items-center gap-3 rounded-card border border-severity-critical bg-surface-100 px-4 py-2 text-xs text-severity-critical">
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
    <div className="min-w-0 px-3 py-2">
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
      <RefreshCw size={24} className="animate-spin text-accent-text" />
      <span className="text-xs">Loading globe…</span>
    </div>
  );
}

/**
 * Keeps children in place on desktop, but escapes the animated AppShell wrapper
 * on phones. That wrapper retains `transform: matrix(1,...)`, which would make
 * a fixed bottom sheet anchor to the page instead of the viewport.
 */
function ViewportPortal({ enabled, children }: { enabled: boolean; children: JSX.Element }): JSX.Element {
  const [host, setHost] = useState<HTMLElement | null>(null);
  useEffect(() => {
    if (enabled) setHost(document.body);
  }, [enabled]);
  return enabled && host ? createPortal(children, host) : children;
}
