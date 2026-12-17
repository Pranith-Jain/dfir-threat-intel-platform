/**
 * Ransomware Intelligence — unified read-model over the static ASSETS
 * manifests (breach-watch, ransomware-groups, breach.house, RansomScope) and
 * the cron-warmed recent-claims payload.
 *
 * Pure composition helpers: callers (api/src/routes/ransomware-intel.ts) load
 * the manifests through their existing cached loaders and pass them in. No
 * upstream fetch, no KV/cache access, no Tor egress, no LLM. Everything here
 * is deterministic so route tests can pin the merged view shapes.
 *
 * The recent-claims payload is NEVER built inline here — it must come from the
 * warmed Cache API / KV last-good slot (see api/src/routes/ransomware-intel.ts)
 * because the free-plan CPU budget can't afford the 9-upstream merge.
 */

import type { BwBreachIndexEntry, BwCategory, BwGroupEntry, BwIndex, BwSeverity } from './breach-watch-manifest';
import type { RansomwareGroupBody, RansomwareGroupRow, RansomwareGroupsIndex } from './ransomware-groups-manifest';
import type { BhCountry, BhGroup, BhLedgerRow, BhSector, BreachHouseIndex } from './breachhouse-manifest';
import type {
  RansomScopeIndex,
  RscCve,
  RscDetection,
  RscGroup,
  RscIoc,
  RscTechnique,
  RscVictim,
} from './ransomscope-manifest';

/* ─── Recent claims payload (subset of /api/v1/ransomware-recent) ───── */

export interface RecentVictim {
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

export interface RecentPayload {
  generated_at: string;
  source: string;
  count: number;
  groups: Array<{ group: string; count: number }>;
  sectors: Array<{ sector: string; count: number; pct: number }>;
  victims: RecentVictim[];
}

/* ─── Shared helpers ─────────────────────────────────────────────────── */

const DAY_MS = 24 * 3600 * 1000;

/** Lowercase alphanumeric key used to join group spellings across sources. */
export function normKey(s: string | null | undefined): string {
  return String(s ?? '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '');
}

function clampLimit(raw: number | undefined, fallback: number, max: number): number {
  if (raw === undefined || !Number.isFinite(raw) || raw <= 0) return fallback;
  return Math.min(Math.floor(raw), max);
}

function clampOffset(raw: number | undefined): number {
  if (raw === undefined || !Number.isFinite(raw) || raw <= 0) return 0;
  return Math.min(Math.floor(raw), 100_000);
}

function clampDays(raw: number | undefined, fallback = 7): number {
  if (raw === undefined || !Number.isFinite(raw) || raw <= 0) return fallback;
  return Math.min(Math.floor(raw), 365);
}

function parseTime(iso: string | null | undefined): number {
  if (!iso) return 0;
  const t = Date.parse(iso);
  return Number.isFinite(t) ? t : 0;
}

function sortByDiscoveredDesc<T extends { discovered: string | null | undefined }>(rows: T[]): T[] {
  return [...rows].sort((a, b) => parseTime(b.discovered) - parseTime(a.discovered));
}

/* ─── Live payload windowing + summary ──────────────────────────────── */

export interface LiveSummary {
  available: boolean;
  generatedAt: string | null;
  source: string | null;
  windowDays: number;
  count: number;
  groups: Array<{ group: string; count: number }>;
  sectors: Array<{ sector: string; count: number; pct: number }>;
  countries: Array<{ country: string; count: number }>;
  trend: Array<{ date: string; count: number }>;
  victims: RecentVictim[];
}

export function summarizeLive(
  payload: RecentPayload | null | undefined,
  days: number,
  nowMs: number = Date.now()
): LiveSummary {
  const windowDays = clampDays(days);
  if (!payload || !Array.isArray(payload.victims) || payload.victims.length === 0) {
    return {
      available: false,
      generatedAt: null,
      source: null,
      windowDays,
      count: 0,
      groups: [],
      sectors: [],
      countries: [],
      trend: [],
      victims: [],
    };
  }
  // The warmed payload is a 7-day slice; any wider window is a no-op.
  const cutoff = windowDays >= 30 ? 0 : nowMs - windowDays * DAY_MS;
  const victims = payload.victims
    .filter((v) => {
      if (!cutoff) return true;
      const t = Date.parse(v.discovered);
      return Number.isFinite(t) && t >= cutoff;
    })
    .slice()
    .sort((a, b) => parseTime(b.discovered) - parseTime(a.discovered));

  const groupCounts = new Map<string, number>();
  const sectorCounts = new Map<string, number>();
  const countryCounts = new Map<string, number>();
  const dayCounts = new Map<string, number>();
  for (const v of victims) {
    groupCounts.set(v.group, (groupCounts.get(v.group) ?? 0) + 1);
    const s = v.sector ?? 'Unknown';
    sectorCounts.set(s, (sectorCounts.get(s) ?? 0) + 1);
    const c = v.country?.trim();
    if (c) countryCounts.set(c, (countryCounts.get(c) ?? 0) + 1);
    const t = Date.parse(v.discovered);
    if (Number.isFinite(t)) {
      const d = new Date(t).toISOString().slice(0, 10);
      dayCounts.set(d, (dayCounts.get(d) ?? 0) + 1);
    }
  }
  const classifiedTotal = victims.filter((v) => v.sector && v.sector !== 'Unknown').length;
  return {
    available: true,
    generatedAt: payload.generated_at ?? null,
    source: payload.source ?? null,
    windowDays,
    count: victims.length,
    groups: [...groupCounts.entries()]
      .map(([group, count]) => ({ group, count }))
      .sort((a, b) => b.count - a.count || a.group.localeCompare(b.group))
      .slice(0, 24),
    sectors: [...sectorCounts.entries()]
      .map(([sector, count]) => ({
        sector,
        count,
        pct: sector === 'Unknown' || classifiedTotal === 0 ? 0 : Math.round((count / classifiedTotal) * 100),
      }))
      .sort((a, b) => b.count - a.count),
    countries: [...countryCounts.entries()]
      .map(([country, count]) => ({ country, count }))
      .sort((a, b) => b.count - a.count || a.country.localeCompare(b.country)),
    trend: [...dayCounts.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .slice(-30)
      .map(([date, count]) => ({ date, count })),
    victims,
  };
}

/* ─── Overview ──────────────────────────────────────────────────────── */

export interface OverviewTopGroup {
  group: string;
  count: number;
  slug: string | null;
  victimsTotal: number;
  online: boolean | null;
  lastSeen: string | null;
}

export interface OverviewTopSector {
  sector: string;
  count: number;
  pct: number;
}

export interface IntelOverviewInput {
  bw: BwIndex;
  rg: RansomwareGroupsIndex;
  bh: BreachHouseIndex;
  bhCountries: BhCountry[];
  rsc: RansomScopeIndex;
  recent: RecentPayload | null;
  days?: number;
  nowMs?: number;
}

export interface IntelOverview {
  generatedAt: string;
  windowDays: number;
  counts: {
    victims: number;
    victims7d: number;
    groups: number;
    groupsOnline: number;
    groupsActiveWeek: number;
    groupsProfiled: number;
    liveVictims: number;
    liveGroups: number;
    breaches: number;
    breachGroups: number;
    breachHouseVictims: number;
    breachHouseGroups: number;
    breachHouseCountries: number;
    breachHouseSectors: number;
    breachHouseBreaches: number;
    iocs: number;
    detections: number;
    techniques: number;
    cves: number;
    stixGroups: number;
    bundleObjects: number;
  };
  live: Omit<LiveSummary, 'victims'>;
  topGroups: OverviewTopGroup[];
  topSectors: OverviewTopSector[];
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
  trend: Array<{ date: string; count: number }>;
  breachTrend: Array<{ date: string; count: number }>;
  recentVictims: RecentVictim[];
  recentBreaches: BwBreachIndexEntry[];
}

export function buildOverview(input: IntelOverviewInput): IntelOverview {
  const days = clampDays(input.days);
  const nowMs = input.nowMs ?? Date.now();
  const live = summarizeLive(input.recent, days, nowMs);

  let directoryVictimsTotal = 0;
  let directoryVictims7d = 0;
  for (const g of input.rg.groups) {
    directoryVictimsTotal += Number.isFinite(g.victims_total) ? g.victims_total : 0;
    directoryVictims7d += Number.isFinite(g.victims_7d) ? g.victims_7d : 0;
  }

  const directoryByKey = new Map<string, RansomwareGroupRow>();
  for (const g of input.rg.groups) directoryByKey.set(normKey(g.name || g.slug), g);

  const topGroups: OverviewTopGroup[] = (
    live.groups.length > 0
      ? live.groups.slice(0, 12)
      : input.bw.groups.slice(0, 12).map((g) => ({ group: g.name, count: g.count }))
  ).map((g) => {
    const dir = directoryByKey.get(normKey(g.group));
    return {
      group: dir?.name ?? g.group,
      count: g.count,
      slug: dir?.slug ?? null,
      victimsTotal: dir?.victims_total ?? 0,
      online: dir?.online ?? null,
      lastSeen: dir?.last_seen ?? null,
    };
  });

  const bhCountryBreachWatch = new Map<string, number>();
  for (const b of input.bw.breachIndex) {
    const code = (b.country ?? '').trim().toUpperCase();
    if (code) bhCountryBreachWatch.set(code, (bhCountryBreachWatch.get(code) ?? 0) + 1);
  }
  const topCountries = [...input.bhCountries]
    .sort((a, b) => b.total - a.total || a.code.localeCompare(b.code))
    .slice(0, 12)
    .map((c) => ({
      code: c.code,
      name: c.name,
      ransomware: c.ransomware,
      breaches: c.breaches,
      leads: c.leads,
      total: c.total,
      breachWatch: bhCountryBreachWatch.get(c.code.toUpperCase()) ?? 0,
    }));

  const bhSectorTotal = input.bh.sectors.reduce((s, x) => s + (x.victims || 0), 0) || 1;
  const liveSectorByKey = new Map<string, number>();
  for (const s of live.sectors) liveSectorByKey.set(normKey(s.sector), s.count);
  const topIndustries = [...input.bh.sectors]
    .sort((a, b) => b.victims - a.victims || a.name.localeCompare(b.name))
    .slice(0, 12)
    .map((s) => ({
      slug: s.slug,
      name: s.name,
      victims: s.victims,
      url: s.url,
      liveClaims: liveSectorByKey.get(normKey(s.name)) ?? 0,
    }));

  const topSectors: OverviewTopSector[] =
    live.sectors.length > 0
      ? live.sectors.slice(0, 12)
      : [...input.bh.sectors]
          .sort((a, b) => b.victims - a.victims)
          .slice(0, 12)
          .map((s) => ({
            sector: s.name,
            count: s.victims,
            pct: Math.round((s.victims / bhSectorTotal) * 100),
          }));

  // Breach discovered-date trend from the breach-watch index (wider window
  // than the 7-day live payload, so 30D/90D views still have a series).
  const breachDayCounts = new Map<string, number>();
  const bwCutoff = days >= 90 ? 0 : nowMs - days * DAY_MS;
  for (const b of input.bw.breachIndex) {
    const t = Date.parse(b.discovered);
    if (!Number.isFinite(t)) continue;
    if (bwCutoff && t < bwCutoff) continue;
    const d = new Date(t).toISOString().slice(0, 10);
    breachDayCounts.set(d, (breachDayCounts.get(d) ?? 0) + 1);
  }
  const breachTrend = [...breachDayCounts.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .slice(-30)
    .map(([date, count]) => ({ date, count }));

  const recentBreaches = [...input.bw.breachIndex]
    .sort((a, b) => parseTime(b.discovered) - parseTime(a.discovered) || a.slug.localeCompare(b.slug))
    .slice(0, 15);

  return {
    generatedAt: new Date(nowMs).toISOString(),
    windowDays: days,
    counts: {
      victims: directoryVictimsTotal,
      victims7d: directoryVictims7d,
      groups: input.rg.counts.groups,
      groupsOnline: input.rg.counts.sites_up,
      groupsActiveWeek: input.rg.counts.active_week,
      groupsProfiled: input.rg.counts.profiled,
      liveVictims: live.count,
      liveGroups: live.groups.length,
      breaches: input.bw.counts.breaches,
      breachGroups: input.bw.counts.groups,
      breachHouseVictims: input.bh.counts.victims ?? input.bh.victims.length,
      breachHouseGroups: input.bh.counts.groups ?? input.bh.groups.length,
      breachHouseCountries: input.bh.counts.countries ?? input.bhCountries.length,
      breachHouseSectors: input.bh.counts.sectors ?? input.bh.sectors.length,
      breachHouseBreaches: input.bh.counts.breaches ?? input.bh.breaches.length,
      iocs: input.rsc.counts.iocs ?? 0,
      detections: input.rsc.counts.detections ?? 0,
      techniques: input.rsc.counts.techniques ?? 0,
      cves: input.rsc.counts.cves ?? 0,
      stixGroups: input.rsc.counts.groups ?? input.rsc.groups.length,
      bundleObjects: input.rsc.counts.bundleObjects ?? 0,
    },
    live: {
      available: live.available,
      generatedAt: live.generatedAt,
      source: live.source,
      windowDays: live.windowDays,
      count: live.count,
      groups: live.groups,
      sectors: live.sectors,
      countries: live.countries,
      trend: live.trend,
    },
    topGroups,
    topSectors,
    topIndustries,
    topCountries,
    trend: live.trend,
    breachTrend,
    recentVictims: live.victims.slice(0, 30),
    recentBreaches,
  };
}

/* ─── Victims ───────────────────────────────────────────────────────── */

export type IntelVictimOrigin = 'live' | 'breachhouse' | 'ransomscope';

export interface IntelVictim {
  id: string;
  victim: string;
  group: string | null;
  discovered: string | null;
  sector: string | null;
  country: string | null;
  origin: IntelVictimOrigin;
  sourceUrl: string | null;
  screenUrl?: string | null;
  description?: string | null;
  leakStatus?: string | null;
}

export interface VictimListOptions {
  q?: string;
  group?: string;
  sector?: string;
  country?: string;
  days?: number;
  source?: IntelVictimOrigin | 'all';
  limit?: number;
  offset?: number;
  nowMs?: number;
}

export interface VictimListInput {
  recent: RecentPayload | null;
  bhVictims: BhLedgerRow[];
  rscVictims: RscVictim[];
}

export function buildVictims(input: VictimListInput, opts: VictimListOptions = {}) {
  const all: IntelVictim[] = [];
  for (const v of input.recent?.victims ?? []) {
    all.push({
      id: `live:${v.group}:${v.victim}:${v.discovered}`,
      victim: v.victim,
      group: v.group || null,
      discovered: v.discovered ?? null,
      sector: v.sector ?? null,
      country: v.country ?? null,
      origin: 'live',
      sourceUrl: v.source_url ?? null,
      screenUrl: v.screen_url ?? null,
      description: v.description ?? null,
      leakStatus: null,
    });
  }
  for (const r of input.bhVictims) {
    all.push({
      id: `bh:${r.id}`,
      victim: r.target,
      group: r.group,
      discovered: r.discovered,
      sector: r.sector,
      country: r.country,
      origin: 'breachhouse',
      sourceUrl: r.url ?? null,
      leakStatus: r.leakStatus,
    });
  }
  for (const r of input.rscVictims) {
    all.push({
      id: `rsc:${r.id}`,
      victim: r.name,
      group: r.groupName,
      discovered: r.lastSeen ?? r.firstSeen ?? null,
      sector: null,
      country: null,
      origin: 'ransomscope',
      sourceUrl: r.url ?? null,
      description: r.description || null,
    });
  }

  const needle = opts.q?.trim().toLowerCase();
  const groupNeedle = opts.group?.trim().toLowerCase();
  const sectorNeedle = opts.sector?.trim().toLowerCase();
  const countryNeedle = opts.country?.trim().toLowerCase();
  const cutoff = opts.days ? (opts.nowMs ?? Date.now()) - clampDays(opts.days) * DAY_MS : 0;

  const filtered = all.filter((v) => {
    if (opts.source && opts.source !== 'all' && v.origin !== opts.source) return false;
    if (needle) {
      const hay =
        `${v.victim} ${v.group ?? ''} ${v.sector ?? ''} ${v.country ?? ''} ${v.description ?? ''}`.toLowerCase();
      if (!hay.includes(needle)) return false;
    }
    if (groupNeedle) {
      const g = (v.group ?? '').toLowerCase();
      if (!g.includes(groupNeedle) && !normKey(g).includes(normKey(groupNeedle))) return false;
    }
    if (sectorNeedle && !(v.sector ?? '').toLowerCase().includes(sectorNeedle)) return false;
    if (countryNeedle && !(v.country ?? '').toLowerCase().includes(countryNeedle)) return false;
    if (cutoff) {
      const t = Date.parse(v.discovered ?? '');
      if (!Number.isFinite(t) || t < cutoff) return false;
    }
    return true;
  });

  filtered.sort((a, b) => parseTime(b.discovered) - parseTime(a.discovered) || a.victim.localeCompare(b.victim));

  const limit = clampLimit(opts.limit, 100, 500);
  const offset = clampOffset(opts.offset);
  return {
    total: filtered.length,
    returned: Math.min(limit, Math.max(0, filtered.length - offset)),
    counts: {
      live: all.filter((v) => v.origin === 'live').length,
      breachhouse: all.filter((v) => v.origin === 'breachhouse').length,
      ransomscope: all.filter((v) => v.origin === 'ransomscope').length,
    },
    victims: filtered.slice(offset, offset + limit),
  };
}

/* ─── Groups ────────────────────────────────────────────────────────── */

export type IntelGroupSource = 'directory' | 'breachhouse' | 'breach-watch' | 'ransomscope' | 'live';

export interface IntelGroupRow {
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
  sources: IntelGroupSource[];
  directorySlug: string | null;
  breachHouseTargets: number | null;
  breachHouseRecent: string | null;
  breachHouseUrl: string | null;
  breachWatchCount: number | null;
  breachWatchTopCategory: BwCategory | null;
  ransomScopeSlug: string | null;
  ransomScopeUrl: string | null;
  liveClaims: number;
}

export interface GroupListInput {
  rg: Pick<RansomwareGroupsIndex, 'groups' | 'counts'>;
  bhGroups: BhGroup[];
  bwGroups: BwGroupEntry[];
  rscGroups: RscGroup[];
  recent: RecentPayload | null;
}

function buildAllGroups(input: GroupListInput): IntelGroupRow[] {
  const map = new Map<string, IntelGroupRow>();
  const ensure = (key: string, seed: Partial<IntelGroupRow> & { name: string }): IntelGroupRow => {
    let row = map.get(key);
    if (!row) {
      row = {
        slug: seed.slug ?? normKey(seed.name),
        victims7d: 0,
        victimsTotal: 0,
        lastSeen: null,
        origins: [],
        online: null,
        mirrors: 0,
        upMirrors: 0,
        hasProfile: false,
        blurb: '',
        sources: [],
        directorySlug: null,
        breachHouseTargets: null,
        breachHouseRecent: null,
        breachHouseUrl: null,
        breachWatchCount: null,
        breachWatchTopCategory: null,
        ransomScopeSlug: null,
        ransomScopeUrl: null,
        liveClaims: 0,
        ...seed,
      };
      map.set(key, row);
    }
    return row;
  };
  const addSource = (row: IntelGroupRow, source: IntelGroupSource): void => {
    if (!row.sources.includes(source)) row.sources.push(source);
  };

  for (const g of input.rg.groups) {
    const key = normKey(g.name || g.slug) || g.slug;
    const row = ensure(key, {
      slug: g.slug,
      name: g.name || g.slug,
      victims7d: g.victims_7d ?? 0,
      victimsTotal: g.victims_total ?? 0,
      lastSeen: g.last_seen ?? null,
      origins: Array.isArray(g.origins) ? [...g.origins] : [],
      online: g.online ?? null,
      mirrors: g.mirrors ?? 0,
      upMirrors: g.up_mirrors ?? 0,
      hasProfile: Boolean(g.has_profile),
      blurb: g.blurb ?? '',
      directorySlug: g.slug,
    });
    row.directorySlug = g.slug;
    addSource(row, 'directory');
  }

  for (const g of input.bhGroups) {
    const key = normKey(g.name) || normKey(g.slug);
    const row = ensure(key, { slug: g.slug || key, name: g.name || g.slug });
    row.breachHouseTargets = g.targets ?? null;
    row.breachHouseRecent = g.recent ?? null;
    row.breachHouseUrl = g.url ?? null;
    if (!row.slug) row.slug = g.slug;
    addSource(row, 'breachhouse');
  }

  for (const g of input.bwGroups) {
    const key = normKey(g.name);
    const row = ensure(key, { name: g.name });
    row.breachWatchCount = g.count ?? null;
    row.breachWatchTopCategory = g.topCategory ?? null;
    addSource(row, 'breach-watch');
  }

  for (const g of input.rscGroups) {
    const key = normKey(g.name) || normKey(g.slug);
    const row = ensure(key, { slug: g.slug || key, name: g.name || g.slug });
    row.ransomScopeSlug = g.slug ?? null;
    row.ransomScopeUrl = g.url ?? null;
    addSource(row, 'ransomscope');
  }

  for (const g of input.recent?.groups ?? []) {
    const key = normKey(g.group);
    if (!key) continue;
    const row = ensure(key, { name: g.group });
    row.liveClaims = g.count ?? 0;
    addSource(row, 'live');
  }

  return [...map.values()];
}

export type IntelGroupSort = 'recent' | 'name' | 'victims' | 'total' | 'targets';

export interface GroupListOptions {
  q?: string;
  status?: 'online' | 'offline' | 'unknown';
  activeWeek?: boolean;
  hasProfile?: boolean;
  source?: IntelGroupSource;
  sort?: IntelGroupSort;
  limit?: number;
  offset?: number;
}

export function listIntelGroups(input: GroupListInput, opts: GroupListOptions = {}) {
  const all = buildAllGroups(input);
  const needle = opts.q?.trim().toLowerCase();
  const weekCutoff = Date.now() - 7 * DAY_MS;

  const filtered = all.filter((g) => {
    if (opts.status === 'online' && g.online !== true) return false;
    if (opts.status === 'offline' && g.online !== false) return false;
    if (opts.status === 'unknown' && g.online !== null) return false;
    if (opts.activeWeek) {
      const latest = parseTime(g.lastSeen) || parseTime(g.breachHouseRecent);
      if (!latest || latest < weekCutoff) return false;
    }
    if (opts.hasProfile && !g.hasProfile) return false;
    if (opts.source && !g.sources.includes(opts.source)) return false;
    if (needle) {
      const hay = `${g.slug} ${g.name} ${g.blurb} ${g.origins.join(' ')}`.toLowerCase();
      if (!hay.includes(needle)) return false;
    }
    return true;
  });

  const sort = opts.sort ?? 'recent';
  filtered.sort((a, b) => {
    if (sort === 'name') return a.name.localeCompare(b.name);
    if (sort === 'victims') {
      return (
        b.victims7d - a.victims7d ||
        b.victimsTotal - a.victimsTotal ||
        String(b.lastSeen ?? '').localeCompare(String(a.lastSeen ?? ''))
      );
    }
    if (sort === 'total') {
      return (
        b.victimsTotal - a.victimsTotal ||
        (b.breachHouseTargets ?? 0) - (a.breachHouseTargets ?? 0) ||
        a.name.localeCompare(b.name)
      );
    }
    if (sort === 'targets') {
      return (
        (b.breachHouseTargets ?? 0) - (a.breachHouseTargets ?? 0) ||
        b.victimsTotal - a.victimsTotal ||
        a.name.localeCompare(b.name)
      );
    }
    const aLatest = Math.max(parseTime(a.lastSeen), parseTime(a.breachHouseRecent));
    const bLatest = Math.max(parseTime(b.lastSeen), parseTime(b.breachHouseRecent));
    return bLatest - aLatest || b.victims7d - a.victims7d || a.name.localeCompare(b.name);
  });

  const limit = clampLimit(opts.limit, 100, 500);
  const offset = clampOffset(opts.offset);
  return {
    total: filtered.length,
    returned: Math.min(limit, Math.max(0, filtered.length - offset)),
    counts: {
      merged: all.length,
      directory: input.rg.counts.groups,
      breachhouse: input.bhGroups.length,
      breachWatch: input.bwGroups.length,
      ransomscope: input.rscGroups.length,
    },
    groups: filtered.slice(offset, offset + limit),
  };
}

export interface GroupDetailInput extends GroupListInput {
  directoryBody: RansomwareGroupBody | null;
  slug: string;
}

export function getIntelGroupDetail(input: GroupDetailInput) {
  const all = buildAllGroups(input);
  const targetSlug = input.slug.trim().toLowerCase();
  const targetKey = normKey(input.slug);
  const merged = all.find(
    (g) =>
      g.slug.toLowerCase() === targetSlug ||
      (g.directorySlug ?? '').toLowerCase() === targetSlug ||
      normKey(g.name) === targetKey ||
      g.ransomScopeSlug?.toLowerCase() === targetSlug
  );
  const rscGroup =
    input.rscGroups.find(
      (g) =>
        g.slug.toLowerCase() === targetSlug ||
        normKey(g.name) === targetKey ||
        g.aliases.some((a) => normKey(a) === targetKey)
    ) ?? null;
  if (!merged && !input.directoryBody && !rscGroup) return null;

  const key = normKey(merged?.name ?? rscGroup?.name ?? input.slug);
  const liveVictims = (input.recent?.victims ?? [])
    .filter((v) => normKey(v.group) === key)
    .sort((a, b) => parseTime(b.discovered) - parseTime(a.discovered))
    .slice(0, 25);

  const group: IntelGroupRow =
    merged ??
    ({
      slug: rscGroup?.slug ?? input.slug.toLowerCase(),
      name: rscGroup?.name ?? input.slug,
      victims7d: 0,
      victimsTotal: 0,
      lastSeen: null,
      origins: [],
      online: null,
      mirrors: 0,
      upMirrors: 0,
      hasProfile: false,
      blurb: rscGroup?.description ?? '',
      sources: rscGroup ? ['ransomscope'] : [],
      directorySlug: null,
      breachHouseTargets: null,
      breachHouseRecent: null,
      breachHouseUrl: null,
      breachWatchCount: null,
      breachWatchTopCategory: null,
      ransomScopeSlug: rscGroup?.slug ?? null,
      ransomScopeUrl: rscGroup?.url ?? null,
      liveClaims: 0,
    } satisfies IntelGroupRow);

  return {
    group,
    directory: input.directoryBody,
    breachhouse: {
      url: group.breachHouseUrl,
      targets: group.breachHouseTargets,
      recent: group.breachHouseRecent,
    },
    breachWatch:
      group.breachWatchCount !== null
        ? { count: group.breachWatchCount, topCategory: group.breachWatchTopCategory }
        : null,
    ransomscope: rscGroup,
    liveVictims,
  };
}

/* ─── Countries ─────────────────────────────────────────────────────── */

export interface IntelCountryRow {
  code: string;
  name: string;
  ransomware: number;
  breaches: number;
  leads: number;
  total: number;
  breachWatch: number;
  url: string | null;
}

export function listIntelCountries(
  input: { bhCountries: BhCountry[]; bw: BwIndex },
  opts: { q?: string; limit?: number; offset?: number } = {}
) {
  const map = new Map<string, IntelCountryRow>();
  for (const c of input.bhCountries) {
    const code = c.code.toUpperCase();
    map.set(code, {
      code,
      name: c.name,
      ransomware: c.ransomware ?? 0,
      breaches: c.breaches ?? 0,
      leads: c.leads ?? 0,
      total: c.total ?? 0,
      breachWatch: 0,
      url: c.url ?? null,
    });
  }
  let breachWatchTotal = 0;
  for (const b of input.bw.breachIndex) {
    const code = (b.country ?? '').trim().toUpperCase();
    if (!code) continue;
    breachWatchTotal++;
    const row = map.get(code);
    if (row) row.breachWatch++;
    else {
      map.set(code, {
        code,
        name: code,
        ransomware: 0,
        breaches: 0,
        leads: 0,
        total: 0,
        breachWatch: 1,
        url: null,
      });
    }
  }
  const needle = opts.q?.trim().toLowerCase();
  const filtered = [...map.values()]
    .filter((c) => !needle || `${c.code} ${c.name}`.toLowerCase().includes(needle))
    .sort((a, b) => b.total - a.total || b.breachWatch - a.breachWatch || a.name.localeCompare(b.name));
  const limit = clampLimit(opts.limit, 100, 500);
  const offset = clampOffset(opts.offset);
  return {
    total: filtered.length,
    returned: Math.min(limit, Math.max(0, filtered.length - offset)),
    breachWatchTotal,
    countries: filtered.slice(offset, offset + limit),
  };
}

/* ─── Industries / sectors ──────────────────────────────────────────── */

export interface IntelIndustryRow {
  slug: string;
  name: string;
  victims: number;
  sharePct: number;
  liveClaims: number;
  url: string | null;
}

export function listIntelIndustries(
  input: { bhSectors: BhSector[]; recent: RecentPayload | null; days?: number; nowMs?: number },
  opts: { q?: string; limit?: number; offset?: number } = {}
) {
  const live = summarizeLive(input.recent, input.days ?? 7, input.nowMs);
  const liveByKey = new Map<string, number>();
  for (const s of live.sectors) liveByKey.set(normKey(s.sector), s.count);

  const rows: IntelIndustryRow[] = [];
  const seen = new Set<string>();
  const totalBh = input.bhSectors.reduce((s, x) => s + (x.victims || 0), 0) || 1;
  for (const s of input.bhSectors) {
    const key = normKey(s.name) || normKey(s.slug);
    seen.add(key);
    rows.push({
      slug: s.slug,
      name: s.name,
      victims: s.victims ?? 0,
      sharePct: Math.round(((s.victims ?? 0) / totalBh) * 100),
      liveClaims: liveByKey.get(key) ?? 0,
      url: s.url ?? null,
    });
  }
  for (const s of live.sectors) {
    const key = normKey(s.sector);
    if (seen.has(key)) continue;
    seen.add(key);
    rows.push({
      slug: key.toLowerCase(),
      name: s.sector,
      victims: 0,
      sharePct: 0,
      liveClaims: s.count,
      url: null,
    });
  }
  const needle = opts.q?.trim().toLowerCase();
  const filtered = rows
    .filter((r) => !needle || r.name.toLowerCase().includes(needle) || r.slug.includes(needle))
    .sort((a, b) => b.victims + b.liveClaims - (a.victims + a.liveClaims) || a.name.localeCompare(b.name));
  const limit = clampLimit(opts.limit, 100, 500);
  const offset = clampOffset(opts.offset);
  return {
    total: filtered.length,
    returned: Math.min(limit, Math.max(0, filtered.length - offset)),
    bhTotalVictims: totalBh,
    liveTotal: live.count,
    sectors: filtered.slice(offset, offset + limit),
  };
}

/* ─── TTPs (techniques + detections + CVEs) ─────────────────────────── */

export interface TtpListOptions {
  q?: string;
  tactic?: string;
  ruleType?: string;
  group?: string;
  limit?: number;
  offset?: number;
  detectionLimit?: number;
  cveLimit?: number;
}

export function buildTtps(
  input: {
    index: RansomScopeIndex;
    techniques: RscTechnique[];
    detections: RscDetection[];
    cves: RscCve[];
  },
  opts: TtpListOptions = {}
) {
  const needle = opts.q?.trim().toLowerCase();
  const tacticNeedle = opts.tactic?.trim().toLowerCase();
  const ruleNeedle = opts.ruleType?.trim().toLowerCase();
  const groupNeedle = opts.group?.trim().toLowerCase();

  const tacticCounts = new Map<string, number>();
  for (const t of input.techniques) {
    const tactic = t.tactic ?? 'Unmapped';
    tacticCounts.set(tactic, (tacticCounts.get(tactic) ?? 0) + 1);
  }
  const tactics = [...tacticCounts.entries()]
    .map(([tactic, techniques]) => ({ tactic, techniques }))
    .sort((a, b) => b.techniques - a.techniques || a.tactic.localeCompare(b.tactic));

  const ruleTypeCounts = new Map<string, number>();
  for (const d of input.detections) {
    const rt = (d.ruleType ?? 'unknown').toLowerCase();
    ruleTypeCounts.set(rt, (ruleTypeCounts.get(rt) ?? 0) + 1);
  }
  const ruleTypes = [...ruleTypeCounts.entries()]
    .map(([ruleType, count]) => ({ ruleType, count }))
    .sort((a, b) => b.count - a.count || a.ruleType.localeCompare(b.ruleType));

  const filteredTechniques = input.techniques.filter((t) => {
    if (tacticNeedle && !(t.tactic ?? '').toLowerCase().includes(tacticNeedle)) return false;
    if (needle) {
      const hay =
        `${t.techniqueId} ${t.name} ${t.tactic ?? ''} ${t.description ?? ''} ${t.usedBy.join(' ')}`.toLowerCase();
      if (!hay.includes(needle)) return false;
    }
    return true;
  });

  const filteredDetections = input.detections.filter((d) => {
    if (ruleNeedle && (d.ruleType ?? '').toLowerCase() !== ruleNeedle) return false;
    if (groupNeedle && !(d.groupName ?? '').toLowerCase().includes(groupNeedle)) return false;
    if (needle) {
      const hay = `${d.name} ${d.ruleType} ${d.groupName ?? ''} ${d.labels.join(' ')} ${d.logic}`.toLowerCase();
      if (!hay.includes(needle)) return false;
    }
    return true;
  });

  const filteredCves = input.cves.filter((c) => {
    if (!needle) return true;
    const hay = `${c.cveId} ${c.vendor ?? ''} ${c.product ?? ''} ${c.description}`.toLowerCase();
    return hay.includes(needle);
  });

  const limit = clampLimit(opts.limit, 100, 500);
  const offset = clampOffset(opts.offset);
  const detectionLimit = clampLimit(opts.detectionLimit, 50, 200);
  const cveLimit = clampLimit(opts.cveLimit, 25, 200);

  return {
    totals: {
      techniques: input.index.counts.techniques ?? input.techniques.length,
      detections: input.index.counts.detections ?? input.detections.length,
      cves: input.index.counts.cves ?? input.cves.length,
      tactics: tactics.length,
    },
    tactics,
    ruleTypes,
    techniqueTotal: filteredTechniques.length,
    techniqueReturned: Math.min(limit, Math.max(0, filteredTechniques.length - offset)),
    techniques: filteredTechniques.slice(offset, offset + limit),
    detectionTotal: filteredDetections.length,
    detections: filteredDetections.slice(0, detectionLimit),
    cveTotal: filteredCves.length,
    cves: filteredCves.slice(0, cveLimit),
  };
}

/* ─── IOCs ──────────────────────────────────────────────────────────── */

export function listIntelIocs(
  input: { iocs: RscIoc[]; counts: Record<string, number> },
  opts: { q?: string; type?: string; group?: string; limit?: number; offset?: number } = {}
) {
  const typeCounts = new Map<string, number>();
  for (const i of input.iocs) {
    const t = (i.type ?? 'unknown').toLowerCase();
    typeCounts.set(t, (typeCounts.get(t) ?? 0) + 1);
  }
  const types = [...typeCounts.entries()]
    .map(([type, count]) => ({ type, count }))
    .sort((a, b) => b.count - a.count || a.type.localeCompare(b.type));

  const needle = opts.q?.trim().toLowerCase();
  const typeNeedle = opts.type?.trim().toLowerCase();
  const groupNeedle = opts.group?.trim().toLowerCase();
  const filtered = input.iocs.filter((i) => {
    if (typeNeedle && (i.type ?? '').toLowerCase() !== typeNeedle) return false;
    if (groupNeedle && !(i.groupName ?? '').toLowerCase().includes(groupNeedle)) return false;
    if (needle) {
      const hay = `${i.type} ${i.value} ${i.pattern} ${i.groupName ?? ''}`.toLowerCase();
      if (!hay.includes(needle)) return false;
    }
    return true;
  });
  const limit = clampLimit(opts.limit, 100, 500);
  const offset = clampOffset(opts.offset);
  return {
    total: filtered.length,
    returned: Math.min(limit, Math.max(0, filtered.length - offset)),
    corpus: input.iocs.length,
    declaredCount: input.counts.iocs ?? input.iocs.length,
    types,
    iocs: filtered.slice(offset, offset + limit),
  };
}

/* ─── Breaches (unified breach ledger) ──────────────────────────────── */

export type IntelBreachSource = 'breach-watch' | 'breachhouse';
export type IntelBreachKind = 'breach' | 'lead' | 'stealer';

export interface IntelBreachRow {
  id: string;
  source: IntelBreachSource;
  kind: IntelBreachKind;
  title: string;
  group: string | null;
  discovered: string | null;
  category: string | null;
  severity: BwSeverity | null;
  country: string | null;
  sizeBytes: number | null;
  leakStatus: string | null;
  sector: string | null;
  url: string | null;
  detailUrl: string | null;
}

export interface BreachListInput {
  bw: BwIndex;
  bhBreaches: BhLedgerRow[];
  bhLeads: BhLedgerRow[];
  bhStealers: BhLedgerRow[];
  recent?: RecentPayload | null;
}

export interface BreachListOptions {
  q?: string;
  source?: IntelBreachSource | 'all';
  kind?: IntelBreachKind | 'all';
  category?: string;
  severity?: string;
  country?: string;
  group?: string;
  days?: number;
  limit?: number;
  offset?: number;
  nowMs?: number;
}

export function listIntelBreaches(input: BreachListInput, opts: BreachListOptions = {}) {
  const all: IntelBreachRow[] = [];
  for (const b of input.bw.breachIndex) {
    all.push({
      id: `bw:${b.slug}`,
      source: 'breach-watch',
      kind: 'breach',
      title: b.title,
      group: b.group,
      discovered: b.discovered,
      category: b.category,
      severity: b.severity,
      country: b.country,
      sizeBytes: b.sizeBytes,
      leakStatus: null,
      sector: null,
      url: null,
      detailUrl: `/api/v1/breach-watch/breaches/${encodeURIComponent(b.slug)}`,
    });
  }
  const pushBh = (rows: BhLedgerRow[], kind: IntelBreachKind): void => {
    for (const r of rows) {
      all.push({
        id: `bh:${kind}:${r.id}`,
        source: 'breachhouse',
        kind,
        title: r.target,
        group: r.group,
        discovered: r.discovered,
        category: null,
        severity: null,
        country: r.country,
        sizeBytes: null,
        leakStatus: r.leakStatus,
        sector: r.sector,
        url: r.url ?? null,
        detailUrl: null,
      });
    }
  };
  pushBh(input.bhBreaches, 'breach');
  pushBh(input.bhLeads, 'lead');
  pushBh(input.bhStealers, 'stealer');

  const needle = opts.q?.trim().toLowerCase();
  const groupNeedle = opts.group?.trim().toLowerCase();
  const countryNeedle = opts.country?.trim().toLowerCase();
  const categoryNeedle = opts.category?.trim().toLowerCase();
  const severityNeedle = opts.severity?.trim().toLowerCase();
  const cutoff = opts.days ? (opts.nowMs ?? Date.now()) - clampDays(opts.days) * DAY_MS : 0;

  const filtered = all.filter((b) => {
    if (opts.source && opts.source !== 'all' && b.source !== opts.source) return false;
    if (opts.kind && opts.kind !== 'all' && b.kind !== opts.kind) return false;
    if (categoryNeedle && !(b.category ?? '').toLowerCase().includes(categoryNeedle)) return false;
    if (severityNeedle && (b.severity ?? '').toLowerCase() !== severityNeedle) return false;
    if (countryNeedle && !(b.country ?? '').toLowerCase().includes(countryNeedle)) return false;
    if (groupNeedle) {
      const g = (b.group ?? '').toLowerCase();
      if (!g.includes(groupNeedle) && !normKey(g).includes(normKey(groupNeedle))) return false;
    }
    if (cutoff) {
      const t = parseTime(b.discovered);
      if (!t || t < cutoff) return false;
    }
    if (needle) {
      const hay =
        `${b.title} ${b.group ?? ''} ${b.country ?? ''} ${b.sector ?? ''} ${b.category ?? ''} ${b.id}`.toLowerCase();
      if (!hay.includes(needle)) return false;
    }
    return true;
  });

  filtered.sort((a, b) => parseTime(b.discovered) - parseTime(a.discovered) || a.title.localeCompare(b.title));

  const limit = clampLimit(opts.limit, 100, 500);
  const offset = clampOffset(opts.offset);
  const byKind = (k: IntelBreachKind): number => all.filter((b) => b.kind === k).length;
  return {
    total: filtered.length,
    returned: Math.min(limit, Math.max(0, filtered.length - offset)),
    counts: {
      breachWatch: input.bw.counts.breaches ?? input.bw.breachIndex.length,
      breaches: byKind('breach'),
      leads: byKind('lead'),
      stealers: byKind('stealer'),
      merged: all.length,
    },
    categories: input.bw.categories ?? [],
    breaches: filtered.slice(offset, offset + limit),
  };
}

/* ─── Sources registry ──────────────────────────────────────────────── */

export interface IntelSourceCard {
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

export interface SourcesInput {
  bw: BwIndex;
  rg: RansomwareGroupsIndex;
  bh: BreachHouseIndex;
  rsc: RansomScopeIndex;
  recent: RecentPayload | null;
}

export function buildSources(input: SourcesInput): { sources: IntelSourceCard[]; generatedAt: string } {
  const live = summarizeLive(input.recent, 7);
  const cards: IntelSourceCard[] = [
    {
      id: 'ransomware-recent',
      name: 'Live ransomware claims',
      site: '/api/v1/ransomware-recent',
      license: 'Aggregated public trackers (ransomware.live, Ransomlook, CTI.FYI, ransomfeed, X, ThreatCluster)',
      description:
        'Cron-warmed, deduplicated 7-day victim-claims feed. The hub reads the warmed Cache API / KV last-good payload — never an inline upstream merge.',
      syncedAt: live.generatedAt,
      counts: [
        { label: 'victims (7d)', value: live.count },
        { label: 'groups (7d)', value: live.groups.length },
        { label: 'sectors (7d)', value: live.sectors.length },
      ],
      links: [
        { label: 'Live victims', url: '/threatintel/ransomware-hub?tab=victims' },
        { label: 'Ransomware feed API', url: '/api/v1/ransomware-recent' },
      ],
    },
    {
      id: 'breach-watch',
      name: 'Breach Watch',
      site: 'public/data/breach-watch',
      license: input.bw.license,
      description: `Aggregated breach and leak corpus from 6 public trackers (${input.bw.source}).`,
      syncedAt: input.bw.lastSyncedAt ?? input.bw.replicatedAt,
      counts: [
        { label: 'breaches', value: input.bw.counts.breaches },
        { label: 'groups', value: input.bw.counts.groups },
        { label: 'categories', value: input.bw.counts.categories },
      ],
      links: [
        { label: 'Unified breach ledger', url: '/threatintel/ransomware-hub?tab=breaches' },
        { label: 'Breach Hub', url: '/threatintel/breach-hub?tab=watch' },
        { label: 'Breach Watch API', url: '/api/v1/breach-watch/' },
      ],
    },
    {
      id: 'ransomware-groups',
      name: 'Ransomware Groups directory',
      site: input.rg.sourceUrl,
      license: input.rg.license,
      description: `Leak-site directory — ${input.rg.source}.`,
      syncedAt: input.rg.syncedAt ?? input.rg.builtAt,
      counts: [
        { label: 'groups', value: input.rg.counts.groups },
        { label: 'sites up', value: input.rg.counts.sites_up },
        { label: 'active (7d)', value: input.rg.counts.active_week },
        { label: 'profiled', value: input.rg.counts.profiled },
      ],
      links: [
        { label: 'Group directory', url: '/threatintel/ransomware-hub?tab=groups' },
        { label: 'Directory API', url: '/api/v1/ransomware-groups/' },
        { label: 'Upstream', url: input.rg.sourceUrl },
      ],
    },
    {
      id: 'breachhouse',
      name: 'BreachHouse',
      site: input.bh.upstream.site,
      license: input.bh.upstream.licence,
      description: `Public-HTML listing mirror — ${input.bh.upstream.apiAccess}. Metadata and upstream deep links only.`,
      syncedAt: input.bh.generatedAt,
      counts: [
        { label: 'victims', value: input.bh.counts.victims ?? 0 },
        { label: 'groups', value: input.bh.counts.groups ?? 0 },
        { label: 'breaches', value: input.bh.counts.breaches ?? 0 },
        { label: 'leads', value: input.bh.counts.leads ?? 0 },
        { label: 'stealers', value: input.bh.counts.stealers ?? 0 },
        { label: 'countries', value: input.bh.counts.countries ?? 0 },
        { label: 'sectors', value: input.bh.counts.sectors ?? 0 },
      ],
      links: [
        { label: 'Victims', url: '/threatintel/ransomware-hub?tab=victims' },
        { label: 'Groups', url: '/threatintel/ransomware-hub?tab=groups' },
        { label: 'Breaches', url: '/threatintel/ransomware-hub?tab=breaches' },
        { label: 'Upstream site', url: input.bh.upstream.site },
        { label: 'Disclaimer', url: input.bh.upstream.disclaimer },
        { label: 'BreachHouse API', url: '/api/v1/breachhouse/' },
      ],
      notes: input.bh.notes,
    },
    {
      id: 'ransomscope',
      name: 'RansomScope',
      site: input.rsc.upstream.site,
      license: input.rsc.upstream.licence,
      description:
        'TLP:CLEAR STIX 2.1 / TAXII mirror — techniques, detections, CVEs and ThreatFox IOCs. Restricted-source records are withheld upstream and never reconstructed.',
      syncedAt: input.rsc.generatedAt,
      counts: [
        { label: 'groups', value: input.rsc.counts.groups ?? 0 },
        { label: 'victims', value: input.rsc.counts.victims ?? 0 },
        { label: 'iocs', value: input.rsc.counts.iocs ?? 0 },
        { label: 'detections', value: input.rsc.counts.detections ?? 0 },
        { label: 'techniques', value: input.rsc.counts.techniques ?? 0 },
        { label: 'cves', value: input.rsc.counts.cves ?? 0 },
      ],
      links: [
        { label: 'TTPs', url: '/threatintel/ransomware-hub?tab=ttps' },
        { label: 'IOCs', url: '/threatintel/ransomware-hub?tab=iocs' },
        { label: 'STIX bundle', url: input.rsc.upstream.stixBundle },
        { label: 'TAXII discovery', url: input.rsc.upstream.taxiiDiscovery },
        { label: 'RSS changelog', url: input.rsc.upstream.rss },
        { label: 'Terms', url: input.rsc.upstream.terms },
        { label: 'RansomScope API', url: '/api/v1/ransomscope/' },
      ],
      policy: input.rsc.upstream.sourcePolicy,
    },
    {
      id: 'leakscope',
      name: 'LeakScope',
      site: 'https://github.com/Ivancastl/LeakScope',
      license: 'MIT (metadata index only)',
      description:
        'Breach and dark-forum leak thread index — title, author, date and engagement metadata only; never links to leaked data.',
      syncedAt: null,
      counts: [],
      links: [
        { label: 'LeakScope API', url: '/api/v1/threat-intel/leakscope?limit=25' },
        { label: 'Re-leaks', url: '/threatintel/darkweb/leaks' },
      ],
    },
  ];
  return { sources: cards, generatedAt: new Date().toISOString() };
}

/* ─── Cross-entity search ───────────────────────────────────────────── */

export interface SearchInput extends SourcesInput {
  bhVictims: BhLedgerRow[];
  bhBreaches: BhLedgerRow[];
  bhLeads: BhLedgerRow[];
  bhStealers: BhLedgerRow[];
  bhGroups: BhGroup[];
  bhCountries: BhCountry[];
  bhSectors: BhSector[];
  rscGroups: RscGroup[];
  rscVictims: RscVictim[];
  rscTechniques: RscTechnique[];
  rscIocs: RscIoc[];
}

export function searchIntel(input: SearchInput, q: string, rawLimit?: number) {
  const query = q.trim();
  const limit = clampLimit(rawLimit, 10, 25);
  const empty = {
    q: query,
    limit,
    groups: [] as ReturnType<typeof listIntelGroups>['groups'],
    victims: [] as IntelVictim[],
    breaches: [] as IntelBreachRow[],
    iocs: [] as RscIoc[],
    techniques: [] as RscTechnique[],
    countries: [] as IntelCountryRow[],
    industries: [] as IntelIndustryRow[],
    counts: { groups: 0, victims: 0, breaches: 0, iocs: 0, techniques: 0, countries: 0, industries: 0 },
  };
  if (!query) return empty;

  const groups = listIntelGroups(
    {
      rg: input.rg,
      bhGroups: input.bhGroups,
      bwGroups: input.bw.groups,
      rscGroups: input.rscGroups,
      recent: input.recent,
    },
    { q: query, limit }
  );
  const victims = buildVictims(
    { recent: input.recent, bhVictims: input.bhVictims, rscVictims: input.rscVictims },
    { q: query, limit }
  );
  const breaches = listIntelBreaches(
    { bw: input.bw, bhBreaches: input.bhBreaches, bhLeads: input.bhLeads, bhStealers: input.bhStealers },
    { q: query, limit }
  );
  const iocs = listIntelIocs({ iocs: input.rscIocs, counts: input.rsc.counts }, { q: query, limit });
  const needle = query.toLowerCase();
  const techMatched = input.rscTechniques.filter((t) =>
    `${t.techniqueId} ${t.name} ${t.tactic ?? ''} ${t.description} ${t.usedBy.join(' ')}`.toLowerCase().includes(needle)
  );
  const countries = listIntelCountries({ bhCountries: input.bhCountries, bw: input.bw }, { q: query, limit });
  const industries = listIntelIndustries({ bhSectors: input.bhSectors, recent: input.recent }, { q: query, limit });

  return {
    q: query,
    limit,
    groups: groups.groups,
    victims: victims.victims,
    breaches: breaches.breaches,
    iocs: iocs.iocs,
    techniques: techMatched.slice(0, limit),
    countries: countries.countries,
    industries: industries.sectors,
    counts: {
      groups: groups.total,
      victims: victims.total,
      breaches: breaches.total,
      iocs: iocs.total,
      techniques: techMatched.length,
      countries: countries.total,
      industries: industries.total,
    },
  };
}
