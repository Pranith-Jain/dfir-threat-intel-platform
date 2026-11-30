/**
 * Rulehound detection-rule catalog — edge loader.
 *
 * Mirrors the public "Rulehound MITRE ATT&CK Detection Rules Catalog" Google
 * Sheet into public/data/rulehound/index.json (built by
 * scripts/build-rulehound.mjs). Read through env.ASSETS — no upstream hop, no
 * key, no KV. The weekly sync workflow refreshes the mirror.
 *
 * The index is a single compact JSON file (~12k rules). Filtering happens in
 * memory on the slim index so every REST route and MCP tool answers from one
 * asset fetch per isolate.
 */

export interface RulehoundTactic {
  tactic: string;
  tacticId: string | null;
}

export interface RulehoundRule {
  id: string;
  title: string;
  source: string;
  severity: string;
  platform: string;
  created: string | null;
  url: string | null;
  ingestedAt: string | null;
  techniqueIds: string[];
  techniqueNames: string[];
  tactics: RulehoundTactic[];
}

export interface RulehoundTab {
  tactic: string;
  tacticId: string | null;
  rows: number;
  name: string;
  gid: string;
  url: string;
}

export interface RulehoundSourceStat {
  name: string;
  rules: number;
  commit: string | null;
}

export interface RulehoundIndex {
  source: string;
  sourceUrl: string;
  sheetId: string;
  license: string;
  builtAt: string;
  syncedAt: string | null;
  about: string;
  counts: {
    rules: number;
    tabRows: number;
    tabs: number;
    techniques: number;
    sources: Record<string, number>;
    severities: Record<string, number>;
  };
  tabs: RulehoundTab[];
  ruleSources: RulehoundSourceStat[];
  rules: RulehoundRule[];
}

const DATA_PATH = '/data/rulehound/index.json';

let cachedIndex: RulehoundIndex | null = null;
let cachedAt: number | null = null;

async function fetchJson<T>(assets: Fetcher, path: string): Promise<T | null> {
  const res = await assets.fetch(new Request(`https://rulehound.local${path}`));
  if (!res.ok) return null;
  return (await res.json()) as T;
}

export async function loadRulehoundIndex(
  assets: Fetcher,
  opts: { forceRefresh?: boolean } = {}
): Promise<RulehoundIndex> {
  if (cachedIndex && !opts.forceRefresh) return cachedIndex;
  const idx = await fetchJson<RulehoundIndex>(assets, DATA_PATH);
  if (!idx || !Array.isArray(idx.rules)) {
    throw new Error(`Rulehound index not found at ${DATA_PATH} — run 'node scripts/build-rulehound.mjs' first.`);
  }
  cachedIndex = idx;
  cachedAt = Date.now();
  return idx;
}

export interface RulehoundFilterOptions {
  q?: string;
  source?: string;
  severity?: string;
  tactic?: string;
  technique?: string;
  platform?: string;
  limit?: number;
  offset?: number;
}

/** Case-insensitive filter over the slim index. Returns the filtered slice. */
export function filterRulehoundRules(
  idx: RulehoundIndex,
  opts: RulehoundFilterOptions = {}
): { total: number; returned: number; offset: number; rules: RulehoundRule[] } {
  const { q, source, severity, tactic, technique, platform, limit = 50, offset = 0 } = opts;
  const needle = q?.trim().toLowerCase();
  const src = source?.trim().toLowerCase();
  const sev = severity?.trim().toLowerCase();
  const tac = tactic?.trim().toLowerCase();
  const tech = technique?.trim().toUpperCase();
  const plat = platform?.trim().toLowerCase();

  const matched: RulehoundRule[] = [];
  for (const r of idx.rules) {
    if (src && r.source.toLowerCase() !== src) continue;
    if (sev && r.severity.toLowerCase() !== sev) continue;
    if (tac && !r.tactics.some((t) => t.tactic.toLowerCase() === tac || (t.tacticId ?? '').toLowerCase() === tac))
      continue;
    if (tech && !r.techniqueIds.some((t) => t.toUpperCase() === tech)) continue;
    if (plat && !r.platform.toLowerCase().includes(plat)) continue;
    if (
      needle &&
      !`${r.title} ${r.id} ${r.source} ${r.platform} ${r.techniqueIds.join(' ')} ${r.techniqueNames.join(' ')}`
        .toLowerCase()
        .includes(needle)
    ) {
      continue;
    }
    matched.push(r);
  }
  const safeOffset = Math.max(0, Math.min(offset, matched.length));
  const safeLimit = Math.max(1, Math.min(limit, 500));
  return {
    total: matched.length,
    returned: Math.max(0, Math.min(safeLimit, matched.length - safeOffset)),
    offset: safeOffset,
    rules: matched.slice(safeOffset, safeOffset + safeLimit),
  };
}

export function getRulehoundRule(idx: RulehoundIndex, id: string): RulehoundRule | null {
  const needle = id.trim().toLowerCase();
  return idx.rules.find((r) => r.id.toLowerCase() === needle) ?? null;
}

export function rulehoundCacheStats(): {
  indexLoaded: boolean;
  indexAgeMs: number | null;
  rules: number;
} {
  return {
    indexLoaded: cachedIndex !== null,
    indexAgeMs: cachedAt ? Date.now() - cachedAt : null,
    rules: cachedIndex?.rules.length ?? 0,
  };
}

export function _resetRulehoundCacheForTests(): void {
  cachedIndex = null;
  cachedAt = null;
}
