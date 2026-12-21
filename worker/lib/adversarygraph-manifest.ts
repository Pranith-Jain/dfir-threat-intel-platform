/**
 * 1200km / AdversaryGraph / Threat Matrix manifest — metadata-only mirror.
 *
 * Edge loader for public/data/adversarygraph/index.json, built by
 * scripts/sync-adversarygraph.mjs and read through env.ASSETS — no D1, no KV,
 * no runtime upstream hop.
 *
 * Licence boundary: the 1200km site repository publishes no reuse licence and
 * AdversaryGraph carries the Personal Use License. Only factual metadata
 * (versions, capability names, counts, link labels, short descriptions) is
 * mirrored, always with a deep link to the canonical upstream page.
 */
import { fetchJsonAsset } from './manifest-cache';

export interface AgLink {
  label: string;
  url: string;
  primary: boolean;
}

export interface AgResearchItem {
  id: string;
  title: string;
  url: string;
  question: string;
  facts: Record<string, string>;
  links: AgLink[];
}

export interface AgDocSite {
  eyebrow: string;
  title: string;
  description: string;
  links: AgLink[];
}

export interface AgRepo {
  name: string;
  url: string;
  private: boolean;
  description: string;
  tags: string[];
  links: AgLink[];
}

export interface AgGuide {
  section: string;
  title: string;
  url: string;
  description: string;
  tags: string[];
}

export interface AdversaryGraphIndex {
  generatedAt: string;
  upstream: {
    site: string;
    siteRepo: string;
    siteLicense: string;
    adversaryGraphRepo: string;
    adversaryGraphLicense: string;
    docsUrl: string;
    threatMatrixUrl: string;
    ctiUrl: string;
  };
  site: {
    name: string;
    description: string;
    author: string;
    jobTitle: string;
    employer: string;
    location: string;
  };
  adversarygraph: {
    name: string;
    latestRelease: string | null;
    latestReleaseTag: string | null;
    releasePublishedAt: string | null;
    operatingSystem: string;
    repositoryUrl: string;
    documentationUrl: string;
    license: { name?: string; url?: string };
    capabilities: {
      version: string | null;
      publicWeb: string[];
      selfHostedDocker: string[];
      links: Record<string, string>;
    };
    boundary: string;
  };
  threatMatrix: {
    name: string;
    alias: string;
    url: string;
    relationship: string;
    supersededAliases: string[];
    frameworks: string[];
    techniquePages: number | null;
    actorPages: number | null;
    entityPages: number | null;
    verifiedAt: string | null;
    dataModel: string;
  };
  portfolio: Array<{ name: string; type: string; status: string; canonical_url: string }>;
  research: AgResearchItem[];
  docs: AgDocSite[];
  repos: AgRepo[];
  guides: AgGuide[];
  counts: { research: number; docs: number; repos: number; guides: number };
}

const DATA_PATH = '/data/adversarygraph/index.json';
const HOST = 'https://adversarygraph.local';
const CACHE_TTL_MS = 5 * 60 * 1000;

let cached: AdversaryGraphIndex | null = null;
let cachedAt = 0;
let cacheHits = 0;
let cacheMisses = 0;

export async function loadAdversaryGraphIndex(assets: Fetcher, force = false): Promise<AdversaryGraphIndex | null> {
  const now = Date.now();
  if (!force && cached && now - cachedAt < CACHE_TTL_MS) {
    cacheHits += 1;
    return cached;
  }
  cacheMisses += 1;
  const idx = await fetchJsonAsset<AdversaryGraphIndex>(assets, DATA_PATH, HOST);
  if (idx) {
    cached = idx;
    cachedAt = now;
  }
  return idx ?? cached;
}

function matches(hay: string, q: string): boolean {
  return hay.toLowerCase().includes(q);
}

/** Filter the selected research cards by keyword across title/question/facts. Pure. */
export function filterAdversaryGraphResearch(index: AdversaryGraphIndex, q?: string): AgResearchItem[] {
  const needle = (q ?? '').trim().toLowerCase();
  if (!needle) return index.research;
  return index.research.filter((r) =>
    matches(`${r.title} ${r.question} ${Object.values(r.facts).join(' ')}`, needle)
  );
}

/** Filter the guide/article list by section and keyword. Pure. */
export function filterAdversaryGraphGuides(
  index: AdversaryGraphIndex,
  opts: { section?: string; q?: string } = {}
): AgGuide[] {
  const needle = (opts.q ?? '').trim().toLowerCase();
  const section = (opts.section ?? '').trim().toLowerCase();
  return index.guides.filter((g) => {
    if (section && g.section.toLowerCase() !== section) return false;
    if (needle && !matches(`${g.title} ${g.description} ${g.tags.join(' ')}`, needle)) return false;
    return true;
  });
}

export function adversaryGraphCacheStats() {
  return { cached: Boolean(cached), hits: cacheHits, misses: cacheMisses };
}

export function _resetAdversaryGraphCacheForTests(): void {
  cached = null;
  cachedAt = 0;
  cacheHits = 0;
  cacheMisses = 0;
}
