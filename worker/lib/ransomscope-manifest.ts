/**
 * RansomScope manifest — redistributable (TLP:CLEAR) slice of ransomscope.com.
 *
 * Edge loader for the STIX 2.1 / TAXII feed mirror built by
 * scripts/build-ransomscope-manifest.mjs. Only attribution-preserving records
 * from the producer's public, freely-redistributable bundle are shipped;
 * Ransomware.live-restricted victim/group data is withheld upstream and is
 * never reconstructed from the Supabase tables. No runtime upstream hop.
 */
import { fetchJsonAsset, type BodyCache, recordHit, trackHit } from './manifest-cache';

export interface RscUpstream {
  site: string;
  stixBundle: string;
  taxiiDiscovery: string;
  rss: string;
  licence: string;
  terms: string;
  methodology: string;
  sourcePolicy: Array<{ source: string; status: string; redistribution: string }>;
}

export interface RscGroup {
  id: string;
  type: 'threat-actor' | 'intrusion-set';
  name: string;
  slug: string;
  aliases: string[];
  description: string;
  confidence: number | null;
  url: string;
}

export interface RscVictim {
  id: string;
  name: string;
  kind: string | null;
  description: string;
  url: string;
  groupId: string | null;
  groupName: string | null;
  firstSeen: string | null;
  lastSeen: string | null;
  sightingCount: number;
}

export interface RscIoc {
  id: string;
  type: string;
  value: string;
  pattern: string;
  firstSeen: string | null;
  confidence: number | null;
  created: string | null;
  groupId: string | null;
  groupName: string | null;
  url: string;
  sourceUrl: string | null;
}

export interface RscDetection {
  id: string;
  name: string;
  ruleType: string;
  labels: string[];
  logic: string;
  confidence: number | null;
  created: string | null;
  groupId: string | null;
  groupName: string | null;
  url: string;
}

export interface RscCve {
  id: string;
  cveId: string;
  description: string;
  vendor: string | null;
  product: string | null;
  url: string;
  scopeUrl: string;
  created: string | null;
  modified: string | null;
}

export interface RscTechnique {
  id: string;
  techniqueId: string;
  name: string;
  tactic: string | null;
  description: string;
  usedBy: string[];
  url: string;
}

export interface RscChangelogEntry {
  id: string;
  title: string;
  category: string;
  published: string;
  url: string;
  summary: string;
}

export interface RansomScopeIndex {
  generatedAt: string;
  upstream: RscUpstream;
  counts: Record<string, number>;
  groups: RscGroup[];
  techniqueIndex: Array<Pick<RscTechnique, 'id' | 'techniqueId' | 'name' | 'tactic' | 'url'>>;
  cveSample: RscCve[];
  iocSample: RscIoc[];
  detectionSample: RscDetection[];
  changelog: RscChangelogEntry[];
  notes: string[];
}

interface Shard {
  generatedAt?: string;
  count?: number;
  [key: string]: unknown;
}

const DATA_PREFIX = '/data/ransomscope';
const HOST = 'https://ransomscope.local';
const CACHE_MAX = 24;

let cachedIndex: RansomScopeIndex | null = null;
let cachedAt: number | null = null;
const shardCache: BodyCache<unknown> = { map: new Map(), hits: 0, misses: 0 };

export async function loadRansomScopeIndex(
  assets: Fetcher,
  opts: { forceRefresh?: boolean } = {}
): Promise<RansomScopeIndex> {
  if (cachedIndex && !opts.forceRefresh) return cachedIndex;
  const idx = await fetchJsonAsset<RansomScopeIndex>(assets, `${DATA_PREFIX}/index.json`, HOST);
  if (!idx) {
    throw new Error(
      `RansomScope index not found at ${DATA_PREFIX}/index.json — run 'node scripts/build-ransomscope-manifest.mjs' first.`
    );
  }
  cachedIndex = idx;
  cachedAt = Date.now();
  return idx;
}

async function loadShard<T>(assets: Fetcher, key: string, field: string): Promise<T[]> {
  const cached = trackHit(shardCache, key);
  if (cached) return cached as T[];
  const body = await fetchJsonAsset<Shard>(assets, `${DATA_PREFIX}/${key}.json`, HOST);
  const rows = Array.isArray(body?.[field]) ? (body[field] as T[]) : [];
  recordHit(shardCache, key, rows, CACHE_MAX);
  return rows;
}

export const loadRscGroups = (assets: Fetcher) => loadShard<RscGroup>(assets, 'groups', 'groups');
export const loadRscVictims = (assets: Fetcher) => loadShard<RscVictim>(assets, 'victims', 'victims');
export const loadRscIocs = (assets: Fetcher) => loadShard<RscIoc>(assets, 'iocs', 'iocs');
export const loadRscCves = (assets: Fetcher) => loadShard<RscCve>(assets, 'cves', 'cves');
export const loadRscDetections = (assets: Fetcher) => loadShard<RscDetection>(assets, 'detections', 'detections');
export const loadRscTechniques = (assets: Fetcher) => loadShard<RscTechnique>(assets, 'techniques', 'techniques');
export const loadRscChangelog = (assets: Fetcher) => loadShard<RscChangelogEntry>(assets, 'changelog', 'changelog');

function textOf(row: unknown): string {
  const r = row as Record<string, unknown>;
  return [r.name, r.value, r.cveId, r.techniqueId, r.description, r.groupName, r.tactic, r.type]
    .filter((v) => typeof v === 'string')
    .join(' ')
    .toLowerCase();
}

export interface RscListOptions {
  q?: string;
  type?: string;
  group?: string;
  country?: string;
  category?: string;
  ruleType?: string;
  limit?: number;
  offset?: number;
}

export function filterRscRows<T>(rows: T[], opts: RscListOptions = {}, fields: string[] = []): T[] {
  const needle = opts.q?.toLowerCase();
  const out: T[] = [];
  for (const row of rows ?? []) {
    const hay = fields.length
      ? fields
          .map((f) => String((row as Record<string, unknown>)[f] ?? ''))
          .join(' ')
          .toLowerCase()
      : textOf(row);
    if (needle && !hay.includes(needle)) continue;
    const r = row as Record<string, unknown>;
    if (opts.type && String(r.type ?? '').toLowerCase() !== opts.type.toLowerCase()) continue;
    if (opts.ruleType && String(r.ruleType ?? '').toLowerCase() !== opts.ruleType.toLowerCase()) continue;
    if (
      opts.group &&
      !String(r.groupName ?? '')
        .toLowerCase()
        .includes(opts.group.toLowerCase())
    )
      continue;
    if (opts.country && String(r.country ?? '').toLowerCase() !== opts.country.toLowerCase()) continue;
    if (opts.category && String(r.category ?? '').toLowerCase() !== opts.category.toLowerCase()) continue;
    out.push(row);
  }
  const offset = Math.max(0, Math.floor(opts.offset ?? 0));
  const limit = Math.max(1, Math.min(Math.floor(opts.limit ?? 100), 500));
  return out.slice(offset, offset + limit);
}

export function getRscGroup(rows: RscGroup[], key: string): RscGroup | null {
  const n = key.toLowerCase();
  return rows.find((g) => g.slug === n || g.id === key || g.name.toLowerCase() === n) ?? null;
}

export function ransomScopeCacheStats(): {
  indexLoaded: boolean;
  indexAgeMs: number | null;
  shards: number;
  hits: number;
  misses: number;
} {
  return {
    indexLoaded: cachedIndex !== null,
    indexAgeMs: cachedAt ? Date.now() - cachedAt : null,
    shards: shardCache.map.size,
    hits: shardCache.hits,
    misses: shardCache.misses,
  };
}

export function _resetRansomScopeCacheForTests(): void {
  cachedIndex = null;
  cachedAt = null;
  shardCache.map.clear();
  shardCache.hits = 0;
  shardCache.misses = 0;
}
