/**
 * Digital Selection manifest — a CC BY 4.0 mirror of digitalselection.io
 * (curated by Dina Sadek): ~3,670 OSINT / CTI tools, GitHub projects,
 * frameworks, public records and platforms, plus 17 task workflows.
 *
 * Edge loader for public/data/digital-selection/, read through env.ASSETS —
 * no D1, no KV, no public fetch. The slim entries index is loaded once and
 * cached; full bodies live in 24 hash buckets (id → bucket mapping comes from
 * the slim index), and workflows are one JSON file per id.
 *
 * Upstream is CC BY 4.0 — the mirror keeps factual metadata and short
 * original summaries, credits the source, and deep-links every resource.
 */
import { fetchJsonAsset } from './manifest-cache';

export interface DsFacet {
  name: string;
  count: number;
}

export interface DsMode {
  label: string;
  eyebrow: string | null;
  title: string | null;
  lede: string | null;
}

export interface DsSlimEntry {
  id: string;
  name: string;
  url: string;
  section: string;
  category: string | null;
  subcategory: string | null;
  cost: string | null;
  costGroup: string;
  platforms: string[];
  country: string | null;
  state: string | null;
  bucket: string;
}

export interface DsFullEntry extends DsSlimEntry {
  categories: string[];
  subcategories: string[];
  costDetail: string | null;
  multiPlatform: boolean;
  platformFlags: string[];
  license: string | null;
  citing: string | null;
  usage: string | null;
  lastChecked: string | null;
  also: string[];
  files: unknown;
  location: string | null;
  region: string | null;
  languages: string[];
  owner: string | null;
  city: string | null;
  countryOfOrigin: string | null;
  activeSince: string | null;
  accountRequired: boolean | null;
  whatItDoes: string | null;
  notes: string | null;
}

export interface DsWorkflowStepIndex {
  label: string;
  categories: string[];
  count: number;
}

export interface DsWorkflowIndex {
  id: string;
  name: string;
  audience: string;
  guardrail: string;
  resourceCount: number;
  steps: DsWorkflowStepIndex[];
}

export interface DsWorkflowStep extends DsWorkflowStepIndex {
  matches: string[];
}

export interface DsWorkflow extends Omit<DsWorkflowIndex, 'steps'> {
  steps: DsWorkflowStep[];
}

export interface DsNamedLink {
  name: string;
  url: string;
}

export interface DsTextBlock {
  heading: string;
  paragraphs: string[];
  bullets: string[];
  rows: Array<{ term: string; text: string; url: string | null }>;
  legend: Array<{ term: string; text: string }>;
}

export interface DsProse {
  title: string;
  intro: string;
  blocks: DsTextBlock[];
}

export interface DigitalSelectionIndex {
  source: string;
  sourceUrl: string;
  license: string;
  curator: string;
  repo: string;
  upstreamUpdated: string;
  generatedAt: string;
  counts: {
    entries: number;
    tools: number;
    github: number;
    frameworks: number;
    records: number;
    platforms: number;
    workflows: number;
    catalogs: number;
    categories: number;
    subcategories: number;
    bySection: Record<string, number>;
    byCostGroup: Record<string, number>;
  };
  modes: Record<string, DsMode>;
  facets: {
    categories: DsFacet[];
    subcategories: DsFacet[];
    platforms: DsFacet[];
    costs: DsFacet[];
    countries: DsFacet[];
    states: DsFacet[];
  };
  workflows: DsWorkflowIndex[];
  catalogs: DsNamedLink[];
  ethics: DsProse;
  about: DsProse;
  buckets: Record<string, number>;
}

export interface DsEntriesFile {
  generatedAt: string;
  entries: DsSlimEntry[];
}

export interface DsFilterOptions {
  q?: string;
  section?: string;
  category?: string;
  subcategory?: string;
  platform?: string;
  costGroup?: string;
  cost?: string;
  country?: string;
  state?: string;
  limit?: number;
  offset?: number;
}

const DATA_PREFIX = '/data/digital-selection';
const HOST = 'https://ds.local';
const DEFAULT_LIMIT = 100;
const MAX_LIMIT = 500;
const BUCKET_CACHE_MAX = 24;
const WORKFLOW_CACHE_MAX = 24;

let cachedIndex: DigitalSelectionIndex | null = null;
let indexHits = 0;
let indexMisses = 0;
let cachedEntries: DsEntriesFile | null = null;
let entriesHits = 0;
let entriesMisses = 0;
const bucketCache = new Map<string, DsFullEntry[]>();
let bucketHits = 0;
let bucketMisses = 0;
const workflowCache = new Map<string, DsWorkflow>();
let workflowHits = 0;
let workflowMisses = 0;

async function fetchJson<T>(assets: Fetcher, path: string): Promise<T | null> {
  return fetchJsonAsset<T>(assets, path, HOST);
}

function lruGet<T>(cache: Map<string, T>, key: string): T | undefined {
  const v = cache.get(key);
  if (v !== undefined) {
    cache.delete(key);
    cache.set(key, v);
  }
  return v;
}

function lruSet<T>(cache: Map<string, T>, key: string, value: T, max: number): void {
  cache.delete(key);
  cache.set(key, value);
  while (cache.size > max) {
    const oldest = cache.keys().next();
    if (oldest.done) break;
    cache.delete(oldest.value);
  }
}

/** Load + cache the slim index (meta, counts, facets, workflows, prose). */
export async function loadDigitalSelectionIndex(
  assets: Fetcher,
  opts: { forceRefresh?: boolean } = {}
): Promise<DigitalSelectionIndex> {
  if (cachedIndex && !opts.forceRefresh) {
    indexHits++;
    return cachedIndex;
  }
  indexMisses++;
  const idx = await fetchJson<DigitalSelectionIndex>(assets, `${DATA_PREFIX}/index.json`);
  if (!idx) {
    throw new Error(
      `Digital Selection index not found at ${DATA_PREFIX}/index.json — run 'node scripts/sync-digital-selection.mjs' first.`
    );
  }
  cachedIndex = idx;
  return idx;
}

/** Load + cache the slim entries rows (id → bucket mapping). */
export async function loadDigitalSelectionEntries(assets: Fetcher): Promise<DsEntriesFile> {
  if (cachedEntries) {
    entriesHits++;
    return cachedEntries;
  }
  entriesMisses++;
  const data = await fetchJson<DsEntriesFile>(assets, `${DATA_PREFIX}/entries/index.json`);
  if (!data || !Array.isArray(data.entries)) {
    throw new Error(
      `Digital Selection entries index not found at ${DATA_PREFIX}/entries/index.json — run 'node scripts/sync-digital-selection.mjs' first.`
    );
  }
  cachedEntries = data;
  return data;
}

const eq = (needle: string | undefined, value: string | null | undefined): boolean =>
  !needle || (value != null && value.toLowerCase() === needle.trim().toLowerCase());

/** Predicate shared by the paginated filter and the total counter. */
function matchesFilters(r: DsSlimEntry, opts: DsFilterOptions): boolean {
  if (opts.section && r.section.toLowerCase() !== opts.section.trim().toLowerCase()) return false;
  if (!eq(opts.category, r.category)) return false;
  if (!eq(opts.subcategory, r.subcategory)) return false;
  if (opts.costGroup && r.costGroup.toLowerCase() !== opts.costGroup.trim().toLowerCase()) return false;
  if (!eq(opts.cost, r.cost)) return false;
  if (!eq(opts.country, r.country)) return false;
  if (!eq(opts.state, r.state)) return false;
  if (opts.platform && !r.platforms.some((p) => p.toLowerCase() === opts.platform!.trim().toLowerCase())) return false;
  if (opts.q) {
    const needle = opts.q.trim().toLowerCase();
    const hay = `${r.name} ${r.category ?? ''} ${r.subcategory ?? ''} ${r.url} ${r.cost ?? ''}`.toLowerCase();
    if (!hay.includes(needle)) return false;
  }
  return true;
}

/** Filter + paginate slim rows. Default limit 100, hard cap 500. */
export function filterDigitalSelectionEntries(rows: DsSlimEntry[], opts: DsFilterOptions = {}): DsSlimEntry[] {
  const raw = Number(opts.limit ?? DEFAULT_LIMIT);
  const limit = Number.isFinite(raw) ? Math.min(Math.max(1, Math.floor(raw)), MAX_LIMIT) : DEFAULT_LIMIT;
  const rawOffset = Number(opts.offset ?? 0);
  const offset = Number.isFinite(rawOffset) ? Math.max(0, Math.floor(rawOffset)) : 0;
  const out: DsSlimEntry[] = [];
  for (const r of rows) {
    if (!matchesFilters(r, opts)) continue;
    out.push(r);
  }
  return out.slice(offset, offset + limit);
}

/** Total rows matching the filters, before pagination (REST `total`). */
export function countDigitalSelectionEntries(rows: DsSlimEntry[], opts: DsFilterOptions = {}): number {
  let n = 0;
  for (const r of rows) if (matchesFilters(r, opts)) n++;
  return n;
}

/** Resolve a slim row to its full body via the id → bucket mapping. */
export async function getDigitalSelectionEntry(assets: Fetcher, id: string): Promise<DsFullEntry | null> {
  const { entries } = await loadDigitalSelectionEntries(assets);
  const row = entries.find((r) => r.id === id);
  if (!row) return null;
  let bucket = lruGet(bucketCache, row.bucket);
  if (!bucket) {
    bucketMisses++;
    const data = await fetchJson<{ entries: DsFullEntry[] }>(
      assets,
      `${DATA_PREFIX}/entries/buckets/${row.bucket}.json`
    );
    if (!data?.entries) return null;
    bucket = data.entries;
    lruSet(bucketCache, row.bucket, bucket, BUCKET_CACHE_MAX);
  } else {
    bucketHits++;
  }
  return bucket.find((e) => e.id === id) ?? null;
}

/** Load a full workflow body by id (steps carry matched entry ids). */
export async function loadDigitalSelectionWorkflow(assets: Fetcher, id: string): Promise<DsWorkflow | null> {
  const cached = lruGet(workflowCache, id);
  if (cached) {
    workflowHits++;
    return cached;
  }
  workflowMisses++;
  const wf = await fetchJson<DsWorkflow>(assets, `${DATA_PREFIX}/workflows/${id}.json`);
  if (!wf || wf.id !== id) return null;
  lruSet(workflowCache, id, wf, WORKFLOW_CACHE_MAX);
  return wf;
}

export function digitalSelectionCacheStats(): {
  index: { hits: number; misses: number };
  entries: { hits: number; misses: number; rows: number };
  buckets: { hits: number; misses: number; entries: number };
  workflows: { hits: number; misses: number; entries: number };
} {
  return {
    index: { hits: indexHits, misses: indexMisses },
    entries: { hits: entriesHits, misses: entriesMisses, rows: cachedEntries?.entries.length ?? 0 },
    buckets: { hits: bucketHits, misses: bucketMisses, entries: bucketCache.size },
    workflows: { hits: workflowHits, misses: workflowMisses, entries: workflowCache.size },
  };
}

/** Test-only: drop all cached state so consecutive cases stay independent. */
export function _resetDigitalSelectionCacheForTests(): void {
  cachedIndex = null;
  cachedEntries = null;
  bucketCache.clear();
  workflowCache.clear();
  indexHits = indexMisses = entriesHits = entriesMisses = bucketHits = bucketMisses = workflowHits = workflowMisses = 0;
}
