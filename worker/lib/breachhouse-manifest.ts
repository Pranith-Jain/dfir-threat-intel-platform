/**
 * BreachHouse manifest — metadata-only mirror of breach.house public HTML.
 *
 * Edge loader for the mirror built by scripts/build-breachhouse-manifest.mjs.
 * The upstream publishes no reuse licence and disallows its JSON API, so this
 * loader only reads factual metadata + deep links from public listing pages.
 * No upstream prose, credentials, Telegram links or gated content is stored.
 */
import { fetchJsonAsset, type BodyCache, recordHit, trackHit } from './manifest-cache';

export interface BhUpstream {
  site: string;
  robots: string;
  licence: string;
  apiAccess: string;
  disclaimer: string;
  pages: Record<string, string>;
}

export interface BhLedgerRow {
  id: string;
  target: string;
  group: string | null;
  country: string | null;
  sector: string | null;
  sectorSlug: string | null;
  leakStatus: string | null;
  discovered: string | null;
  url: string;
}

export interface BhGroup {
  slug: string;
  name: string;
  targets: number;
  recent: string | null;
  url: string;
}

export interface BhSector {
  slug: string;
  name: string;
  victims: number;
  url: string;
}
export interface BhCountry {
  code: string;
  name: string;
  ransomware: number;
  breaches: number;
  leads: number;
  total: number;
  url: string;
}

export interface BreachHouseIndex {
  generatedAt: string;
  upstream: BhUpstream;
  counts: Record<string, number>;
  notes: string[];
  victims: BhLedgerRow[];
  groups: BhGroup[];
  sectors: BhSector[];
  countries: BhCountry[];
  breaches: BhLedgerRow[];
  leads: BhLedgerRow[];
  stealers: BhLedgerRow[];
}

type Shard = { generatedAt?: string; count?: number } & Record<string, unknown>;

const DATA_PREFIX = '/data/breachhouse';
const HOST = 'https://breachhouse.local';
const CACHE_MAX = 24;

let cachedIndex: BreachHouseIndex | null = null;
let cachedAt: number | null = null;
const shardCache: BodyCache<unknown> = { map: new Map(), hits: 0, misses: 0 };

export async function loadBreachHouseIndex(
  assets: Fetcher,
  opts: { forceRefresh?: boolean } = {}
): Promise<BreachHouseIndex> {
  if (cachedIndex && !opts.forceRefresh) return cachedIndex;
  const idx = await fetchJsonAsset<BreachHouseIndex>(assets, `${DATA_PREFIX}/index.json`, HOST);
  if (!idx) {
    throw new Error(
      `BreachHouse index not found at ${DATA_PREFIX}/index.json — run 'node scripts/build-breachhouse-manifest.mjs' first.`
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

export const loadBhVictims = (assets: Fetcher) => loadShard<BhLedgerRow>(assets, 'victims', 'victims');
export const loadBhGroups = (assets: Fetcher) => loadShard<BhGroup>(assets, 'groups', 'groups');
export const loadBhBreaches = (assets: Fetcher) => loadShard<BhLedgerRow>(assets, 'breaches', 'breaches');
export const loadBhLeads = (assets: Fetcher) => loadShard<BhLedgerRow>(assets, 'leads', 'leads');
export const loadBhStealers = (assets: Fetcher) => loadShard<BhLedgerRow>(assets, 'stealers', 'stealers');
export const loadBhSectors = (assets: Fetcher) => loadShard<BhSector>(assets, 'sectors', 'sectors');
export const loadBhCountries = (assets: Fetcher) => loadShard<BhCountry>(assets, 'countries', 'countries');

export interface BhListOptions {
  q?: string;
  group?: string;
  country?: string;
  sector?: string;
  leakStatus?: string;
  limit?: number;
  offset?: number;
}

const LEDGER_FIELDS = ['target', 'group', 'country', 'sector', 'leakStatus', 'discovered', 'id'];

export function filterBhRows<T>(rows: T[], opts: BhListOptions = {}, fields: string[] = LEDGER_FIELDS): T[] {
  const needle = opts.q?.toLowerCase();
  const out: T[] = [];
  for (const row of rows ?? []) {
    const r = row as Record<string, unknown>;
    const hay = fields
      .map((f) => String(r[f] ?? ''))
      .join(' ')
      .toLowerCase();
    if (needle && !hay.includes(needle)) continue;
    if (
      opts.group &&
      !String(r.group ?? '')
        .toLowerCase()
        .includes(opts.group.toLowerCase())
    )
      continue;
    if (opts.country && String(r.country ?? '').toLowerCase() !== opts.country.toLowerCase()) continue;
    if (
      opts.sector &&
      !String(r.sector ?? r.slug ?? '')
        .toLowerCase()
        .includes(opts.sector.toLowerCase())
    )
      continue;
    if (opts.leakStatus && String(r.leakStatus ?? '').toLowerCase() !== opts.leakStatus.toLowerCase()) continue;
    out.push(row);
  }
  const offset = Math.max(0, Math.floor(opts.offset ?? 0));
  const limit = Math.max(1, Math.min(Math.floor(opts.limit ?? 100), 500));
  return out.slice(offset, offset + limit);
}

export function getBhCountry(rows: BhCountry[], code: string): BhCountry | null {
  const n = code.toUpperCase();
  return rows.find((c) => c.code === n || c.name.toLowerCase() === code.toLowerCase()) ?? null;
}

export function getBhSector(rows: BhSector[], slug: string): BhSector | null {
  return rows.find((s) => s.slug === slug.toLowerCase() || s.name.toLowerCase() === slug.toLowerCase()) ?? null;
}

export function breachHouseCacheStats(): {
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

export function _resetBreachHouseCacheForTests(): void {
  cachedIndex = null;
  cachedAt = null;
  shardCache.map.clear();
  shardCache.hits = 0;
  shardCache.misses = 0;
}
