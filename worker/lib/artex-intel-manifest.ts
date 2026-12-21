/**
 * ARTEX Intel manifest — MIT-licensed IOC lookup from
 * github.com/intel-sauron-ai/artex_intel (Sauron AI job research output,
 * refreshed every 6 hours).
 *
 * Edge loader for the mirror built by scripts/sync-artex-intel.mjs into
 * public/data/artex-intel/ and read through env.ASSETS — no D1, no KV, no
 * runtime upstream hop.
 *
 * Upstream semantics: exact indicator matches are investigative leads, not
 * blocklist verdicts. Rows keep their original priority (P1/P2/P3), context,
 * ATT&CK technique ids and source citations.
 */
import { fetchJsonAsset } from './manifest-cache';

export interface ArtexIntelIoc {
  indicator: string;
  type: string;
  priority: string;
  context: string;
  attack: string[];
  sourceId: string;
  sourceIds: string[];
  sourceUrl: string;
  reported: string;
  reviewBy: string;
  snapshot: string;
}

export interface ArtexIntelSource {
  id: string;
  description: string;
  url: string;
  lookupValues: number;
  contextValues: number;
}

export interface ArtexIntelCoverage {
  checked_utc?: string;
  failed?: Record<string, number>;
  observations?: Record<string, number>;
  overdue?: number;
  priorities?: Record<string, number>;
  unique?: number;
}

export interface ArtexIntelIndex {
  generatedAt: string;
  upstream: {
    repo: string;
    repoUrl: string;
    license: string;
    csvUrl: string;
    sourcesUrl: string;
    reportsUrl: string;
    coverageUrl: string;
    refresh: string;
    caveat: string;
  };
  stats: {
    total: number;
    byType: Record<string, number>;
    byPriority: Record<string, number>;
    bySource: Record<string, number>;
    attackTechniques: string[];
    withAttack: number;
    withReported: number;
    withReviewBy: number;
    snapshots: string[];
    latestSnapshot: string | null;
    sourceCount: number;
  };
  coverage: ArtexIntelCoverage | null;
  reports: Record<string, string> | null;
  sources: ArtexIntelSource[];
}

export interface ArtexIntelFilter {
  q?: string;
  type?: string;
  priority?: string;
  source?: string;
  attack?: string;
  limit?: number;
  offset?: number;
}

const DATA_PREFIX = '/data/artex-intel';
const HOST = 'https://artex-intel.local';
const CACHE_TTL_MS = 5 * 60 * 1000;

let cachedIndex: ArtexIntelIndex | null = null;
let cachedIndexAt = 0;
let cachedIocs: ArtexIntelIoc[] | null = null;
let cachedIocsAt = 0;
let cacheHits = 0;
let cacheMisses = 0;

export async function loadArtexIntelIndex(assets: Fetcher, force = false): Promise<ArtexIntelIndex | null> {
  const now = Date.now();
  if (!force && cachedIndex && now - cachedIndexAt < CACHE_TTL_MS) {
    cacheHits += 1;
    return cachedIndex;
  }
  cacheMisses += 1;
  const idx = await fetchJsonAsset<ArtexIntelIndex>(assets, `${DATA_PREFIX}/index.json`, HOST);
  if (idx) {
    cachedIndex = idx;
    cachedIndexAt = now;
  }
  return idx ?? cachedIndex;
}

export async function loadArtexIntelIocs(assets: Fetcher, force = false): Promise<ArtexIntelIoc[]> {
  const now = Date.now();
  if (!force && cachedIocs && now - cachedIocsAt < CACHE_TTL_MS) {
    cacheHits += 1;
    return cachedIocs;
  }
  cacheMisses += 1;
  const rows = await fetchJsonAsset<ArtexIntelIoc[]>(assets, `${DATA_PREFIX}/iocs.json`, HOST);
  if (Array.isArray(rows)) {
    cachedIocs = rows;
    cachedIocsAt = now;
  }
  return cachedIocs ?? [];
}

/** Filter the flat indicator list. Pure — safe for MCP and route handlers. */
export function filterArtexIntelIocs(rows: ArtexIntelIoc[], filter: ArtexIntelFilter = {}): ArtexIntelIoc[] {
  const q = (filter.q ?? '').trim().toLowerCase();
  const type = (filter.type ?? '').trim().toLowerCase();
  const priority = (filter.priority ?? '').trim().toUpperCase();
  const source = (filter.source ?? '').trim().toLowerCase();
  const attack = (filter.attack ?? '').trim().toUpperCase();
  const limit = Math.min(Math.max(filter.limit ?? 100, 1), 2000);
  const offset = Math.max(filter.offset ?? 0, 0);

  const out: ArtexIntelIoc[] = [];
  for (const row of rows) {
    if (type && row.type.toLowerCase() !== type) continue;
    if (priority && row.priority.toUpperCase() !== priority) continue;
    if (source && !row.sourceIds.some((id) => id.toLowerCase() === source)) continue;
    if (attack && !row.attack.some((t) => t.toUpperCase().startsWith(attack))) continue;
    if (q) {
      const hay = `${row.indicator} ${row.context} ${row.type} ${row.sourceId} ${row.attack.join(' ')}`.toLowerCase();
      if (!hay.includes(q)) continue;
    }
    out.push(row);
  }
  return out.slice(offset, offset + limit);
}

/** Exact-valued lookup (case-insensitive). Returns every row that matches. */
export function lookupArtexIntelIndicator(rows: ArtexIntelIoc[], value: string): ArtexIntelIoc[] {
  const needle = String(value ?? '').trim().toLowerCase();
  if (!needle) return [];
  return rows.filter((row) => row.indicator.toLowerCase() === needle);
}

export function artexIntelCacheStats() {
  return {
    indexCached: Boolean(cachedIndex),
    iocsCached: Boolean(cachedIocs),
    iocCount: cachedIocs?.length ?? 0,
    hits: cacheHits,
    misses: cacheMisses,
  };
}

export function _resetArtexIntelCacheForTests(): void {
  cachedIndex = null;
  cachedIndexAt = 0;
  cachedIocs = null;
  cachedIocsAt = 0;
  cacheHits = 0;
  cacheMisses = 0;
}
