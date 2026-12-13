/**
 * Vulnology manifest — machine-checked CWE formalisation reference.
 *
 * Edge loader for the metadata-only mirror of github.com/chainreactors/vulnology
 * (PolyForm Noncommercial 1.0.0) and the login-gated ChainReactors Cyber
 * platform where the Lean 4 verifier runs live. No Lean source, upstream prose
 * or images are stored: only ids, names, counts, module paths and deep links.
 *
 * Data source: public/data/vulnology/ (built by
 * scripts/build-vulnology-manifest.mjs), read through env.ASSETS — no D1, no
 * KV, no runtime upstream hop.
 */
import { fetchJsonAsset, type BodyCache, recordHit, trackHit } from './manifest-cache';

export interface VulnologyClause {
  source: string | null;
  models: string[];
  theorems: string[];
}

export interface VulnologyWeakness {
  id: string;
  name: string;
  abstraction: string | null;
  status: string | null;
  structure: string | null;
  isCwe: boolean;
  formalized: boolean;
  definition?: string;
  clauses?: VulnologyClause[];
  clauseCount: number;
  theoremCount: number;
  boundaryCount: number;
  module: string | null;
  url: string;
  sourceUrl: string;
}

export interface VulnologyView {
  id: number;
  name: string;
  type: string | null;
  status: string | null;
  members: number;
  url: string;
}

export interface VulnologyCounts {
  catalogEntries: number;
  groupings: number;
  views: number;
  formalized: number;
  parentProofs: number;
  view1000ListedMembers: number;
  view1003ListedMembers: number;
  cweModules: number;
  modModules: number;
  adapterModules: number;
  runnerModules: number;
  coreModules: number;
  theoryModules: number;
  exampleModules: number;
  testModules: number;
}

export interface VulnologyIndex {
  generatedAt: string;
  upstream: {
    repo: string;
    licence: string;
    platform: string;
    platformAccess: string;
    catalogVersion: string | null;
    catalogDate: string | null;
    catalogSource: string | null;
    catalogSha256: string | null;
  };
  counts: VulnologyCounts;
  views: VulnologyView[];
  weaknessIndex: VulnologyWeakness[];
  documented: { kernel: string; claims: string; adapters: string; soundness: string };
  notes: string[];
}

export interface VulnologyProof {
  child: string;
  parent: string;
  views: number[];
  transfers: number;
  boundaries: number;
  transferNames: string[];
  url: string;
}

export interface VulnologyProofFile {
  generatedAt: string;
  upstream: VulnologyIndex['upstream'];
  count: number;
  proofs: VulnologyProof[];
}

const DATA_PREFIX = '/data/vulnology';
const HOST = 'https://vulnology.local';
const BODY_CACHE_MAX = 64;

let cachedIndex: VulnologyIndex | null = null;
let cachedProofs: VulnologyProofFile | null = null;
let cachedAt: number | null = null;
const bodyCache: BodyCache<VulnologyWeakness> = { map: new Map(), hits: 0, misses: 0 };

export async function loadVulnologyIndex(
  assets: Fetcher,
  opts: { forceRefresh?: boolean } = {}
): Promise<VulnologyIndex> {
  if (cachedIndex && !opts.forceRefresh) return cachedIndex;
  const idx = await fetchJsonAsset<VulnologyIndex>(assets, `${DATA_PREFIX}/index.json`, HOST);
  if (!idx) {
    throw new Error(
      `Vulnology index not found at ${DATA_PREFIX}/index.json — run 'node scripts/build-vulnology-manifest.mjs' first.`
    );
  }
  cachedIndex = idx;
  cachedAt = Date.now();
  return idx;
}

export async function loadVulnologyProofs(assets: Fetcher): Promise<VulnologyProofFile | null> {
  if (cachedProofs) return cachedProofs;
  const file = await fetchJsonAsset<VulnologyProofFile>(assets, `${DATA_PREFIX}/proofs.json`, HOST);
  if (file) cachedProofs = file;
  return file;
}

export interface VulnologyListOptions {
  q?: string;
  abstraction?: string;
  status?: string;
  formalized?: boolean;
  limit?: number;
}

/** Filter the slim weakness index. Use `filterVulnologyViews` for view lookup;
 *  the mirror does not attach view membership to every weakness row. */
export function filterVulnologyWeaknesses(idx: VulnologyIndex, opts: VulnologyListOptions = {}): VulnologyWeakness[] {
  const { q, abstraction, status, formalized, limit = 100 } = opts;
  const needle = q?.toLowerCase();
  const out: VulnologyWeakness[] = [];
  for (const w of idx.weaknessIndex ?? []) {
    if (needle && !`${w.id} ${w.name} ${w.abstraction ?? ''}`.toLowerCase().includes(needle)) continue;
    if (abstraction && w.abstraction?.toLowerCase() !== abstraction.toLowerCase()) continue;
    if (status && w.status?.toLowerCase() !== status.toLowerCase()) continue;
    if (formalized !== undefined && w.formalized !== formalized) continue;
    out.push(w);
    if (out.length >= limit) break;
  }
  return out;
}

export function getVulnologyWeaknessFromIndex(idx: VulnologyIndex, id: string): VulnologyWeakness | null {
  const key = /^CWE-/i.test(id) ? id.toUpperCase() : `CWE-${id}`;
  return idx.weaknessIndex?.find((w) => w.id === key) ?? null;
}

export async function getVulnologyWeakness(assets: Fetcher, id: string): Promise<VulnologyWeakness | null> {
  const key = /^CWE-/i.test(id) ? id.toUpperCase() : `CWE-${id}`;
  if (!/^CWE-\d+$/.test(key)) return null;
  const cached = trackHit(bodyCache, key);
  if (cached) return cached;
  const body = await fetchJsonAsset<VulnologyWeakness>(assets, `${DATA_PREFIX}/weaknesses/${key}.json`, HOST);
  if (!body) return null;
  return recordHit(bodyCache, key, body, BODY_CACHE_MAX);
}

export function filterVulnologyViews(idx: VulnologyIndex, opts: { q?: string; limit?: number } = {}): VulnologyView[] {
  const needle = opts.q?.toLowerCase();
  const out: VulnologyView[] = [];
  for (const v of idx.views ?? []) {
    if (needle && !`${v.id} ${v.name}`.toLowerCase().includes(needle)) continue;
    out.push(v);
    if (out.length >= (opts.limit ?? 100)) break;
  }
  return out;
}

export function filterVulnologyProofs(
  file: VulnologyProofFile,
  opts: { child?: string; parent?: string; view?: number; limit?: number } = {}
): VulnologyProof[] {
  const out: VulnologyProof[] = [];
  for (const p of file.proofs ?? []) {
    if (opts.child && p.child.toUpperCase() !== opts.child.toUpperCase()) continue;
    if (opts.parent && p.parent.toUpperCase() !== opts.parent.toUpperCase()) continue;
    if (opts.view !== undefined && !p.views.includes(opts.view)) continue;
    out.push(p);
    if (out.length >= (opts.limit ?? 100)) break;
  }
  return out;
}

export function vulnologyCacheStats(): {
  indexLoaded: boolean;
  indexAgeMs: number | null;
  bodies: number;
  bodyHits: number;
  bodyMisses: number;
} {
  return {
    indexLoaded: cachedIndex !== null,
    indexAgeMs: cachedAt ? Date.now() - cachedAt : null,
    bodies: bodyCache.map.size,
    bodyHits: bodyCache.hits,
    bodyMisses: bodyCache.misses,
  };
}

export function _resetVulnologyCacheForTests(): void {
  cachedIndex = null;
  cachedProofs = null;
  cachedAt = null;
  bodyCache.map.clear();
  bodyCache.hits = 0;
  bodyCache.misses = 0;
}
