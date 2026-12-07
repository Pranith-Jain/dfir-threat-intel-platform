/** Recon-sources manifest (12 external recon/OSINT/AI-security surfaces),
 *  read through env.ASSETS. Built by scripts/build-recon-sources.mjs:
 *  CC0 list + syndication feed mirrored; keyless APIs proxied live by the
 *  edge routes; everything else is names/URLs/categories with deep links. */
import { fetchJsonAsset } from './manifest-cache';

export interface ReconSource {
  id: string;
  name: string;
  url: string;
  kind: 'repo' | 'site' | 'api' | 'feed' | 'directory';
  license: string;
  access: 'mirror' | 'live' | 'feed' | 'deep-link';
  summary: string;
  tags: string[];
}

export interface NamedLink {
  name: string;
  url: string;
  category?: string;
  description?: string;
}

export interface ReconSourcesIndex {
  generatedAt: string;
  sources: ReconSource[];
  counts: {
    sources: number;
    assetDiscoveryEntries: number;
    assetDiscoveryCategories: number;
    artexPotHoneypots: number;
    aiHoneypotDetections: number;
    offensiveAgencyEndpoints: number;
    scanmalwareEndpoints: number;
    osintLinkEntries: number;
    osintLinkCategories: number;
    maxintelTools: number;
    vulnlookupDashboards: number;
    offensiveAiIntelArticles: number;
    aitmplComponents: number;
  };
  assetDiscovery: { categories: string[]; entries: NamedLink[] };
  artexPot: {
    repoUrl: string;
    license: string;
    note: string;
    honeypots: Array<{ name: string; klass: number; url: string }>;
  };
  aiHoneypot: {
    feedUrl: string;
    homeUrl: string;
    note: string;
    detections: Array<{ title: string; url: string; date: string | null; summary: string }>;
  };
  offensiveAgency: {
    apiBase: string;
    docsUrl: string;
    attribution: string;
    endpoints: Array<{ path: string; methods: string[]; summary: string }>;
  };
  scanmalware: {
    apiBase: string;
    docsUrl: string;
    version: string | null;
    endpoints: Array<{ name: string; path: string }>;
    features: string[];
  };
  vulnlookup: {
    baseUrl: string;
    openapiUrl: string;
    note: string;
    dashboards: string[];
  };
  offensiveAiIntel: {
    sections: NamedLink[];
    articles: Array<{
      title: string;
      url: string;
      date: string | null;
      category: string | null;
      evidence: string | null;
      countries: string[];
      sectors: string[];
      tools: string[];
    }>;
  };
  artexSh: {
    asOf: string;
    stats: Array<{ label: string; value: string }>;
    links: NamedLink[];
  };
  osintLink: { categories: string[]; entries: NamedLink[] };
  maxintel: { categories: string[]; tools: NamedLink[] };
  aitmpl: {
    components: Array<{ name: string; type: string; category: string; url: string }>;
  };
  hackllm: { note: string; pages: NamedLink[] };
}

let cached: ReconSourcesIndex | null = null;

export async function loadReconSourcesIndex(assets: Fetcher): Promise<ReconSourcesIndex> {
  if (cached) return cached;
  const idx = await fetchJsonAsset<ReconSourcesIndex>(
    assets,
    '/data/recon-sources/index.json',
    'https://recon-sources.local'
  );
  if (!idx) throw new Error('Recon sources manifest missing — run scripts/build-recon-sources.mjs');
  cached = idx;
  return idx;
}

const matches = (needle: string | undefined, haystack: string): boolean =>
  !needle || haystack.toLowerCase().includes(needle.trim().toLowerCase());

export function filterReconSources(
  index: ReconSourcesIndex,
  opts: { kind?: string; access?: string; q?: string; limit?: number } = {}
): ReconSource[] {
  const { kind, access, q, limit = 50 } = opts;
  return index.sources
    .filter((s) => (!kind || s.kind === kind) && (!access || s.access === access))
    .filter((s) => matches(q, `${s.name} ${s.id} ${s.summary} ${s.tags.join(' ')}`))
    .slice(0, limit);
}

export function getReconSource(index: ReconSourcesIndex, id: string): ReconSource | null {
  return index.sources.find((s) => s.id === id) ?? null;
}

export function filterNamedLinks(
  entries: NamedLink[],
  opts: { category?: string; q?: string; limit?: number } = {}
): NamedLink[] {
  const { category, q, limit = 200 } = opts;
  return entries
    .filter((e) => !category || (e.category ?? '').toLowerCase() === category.trim().toLowerCase())
    .filter((e) => matches(q, `${e.name} ${e.url} ${e.category ?? ''} ${e.description ?? ''}`))
    .slice(0, limit);
}

export function reconSourcesCacheStats(): { loaded: boolean; sources: number } {
  return { loaded: cached !== null, sources: cached?.sources.length ?? 0 };
}

export function _resetReconSourcesCacheForTests(): void {
  cached = null;
}
