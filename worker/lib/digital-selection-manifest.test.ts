import { describe, it, expect, beforeEach } from 'vitest';
import {
  loadDigitalSelectionIndex,
  loadDigitalSelectionEntries,
  getDigitalSelectionEntry,
  filterDigitalSelectionEntries,
  countDigitalSelectionEntries,
  loadDigitalSelectionWorkflow,
  digitalSelectionCacheStats,
  _resetDigitalSelectionCacheForTests,
  type DigitalSelectionIndex,
  type DsSlimEntry,
  type DsFullEntry,
} from './digital-selection-manifest';

function mockAssets(files: Record<string, unknown>): Fetcher {
  return {
    fetch: async (req: Request) => {
      const path = new URL(req.url).pathname;
      const data = files[path];
      if (data === undefined) return new Response(null, { status: 404 });
      return new Response(JSON.stringify(data), { headers: { 'content-type': 'application/json' } });
    },
  } as unknown as Fetcher;
}

function slim(overrides: Partial<DsSlimEntry>): DsSlimEntry {
  return {
    id: 'e-1',
    name: 'Example Tool',
    url: 'https://example.com/tool',
    section: 'tool',
    category: 'Domains & Websites',
    subcategory: 'WHOIS Lookup',
    cost: 'Free',
    costGroup: 'free',
    platforms: ['Web', 'Browser Extension'],
    country: 'United States',
    state: 'Georgia',
    bucket: 'b00',
    ...overrides,
  };
}

const ROWS: DsSlimEntry[] = [
  slim({ id: 'e-1' }),
  slim({
    id: 'e-2',
    name: 'Public Records Search',
    url: 'https://records.example.org',
    section: 'records',
    category: 'Public Records',
    subcategory: 'County Records',
    cost: 'Paid',
    costGroup: 'paid',
    platforms: ['Web'],
    country: 'United Kingdom',
    state: null,
    bucket: 'b01',
  }),
  slim({
    id: 'e-3',
    name: 'GitHub Recon',
    url: 'https://github.com/x/recon',
    section: 'gh',
    category: 'Code Search',
    subcategory: 'Repository Search',
    cost: 'Open-Source',
    costGroup: 'open',
    platforms: ['CLI'],
    country: null,
    state: null,
    bucket: 'b00',
  }),
];

const INDEX: DigitalSelectionIndex = {
  source: 'Digital Selection',
  sourceUrl: 'https://digitalselection.io/',
  license: 'CC BY 4.0 — Digital Selection, curated by Dina Sadek',
  curator: 'Dina Sadek',
  repo: 'dinamsadek/digital-selection',
  upstreamUpdated: '3 Dec 2026',
  generatedAt: '2026-12-13T00:00:00.000Z',
  counts: {
    entries: 3,
    tools: 1,
    github: 1,
    frameworks: 0,
    records: 1,
    platforms: 0,
    workflows: 1,
    catalogs: 1,
    categories: 3,
    subcategories: 3,
    bySection: { tool: 1, records: 1, gh: 1 },
    byCostGroup: { free: 1, paid: 1, open: 1 },
  },
  modes: {},
  facets: {
    categories: [{ name: 'Domains & Websites', count: 1 }],
    subcategories: [{ name: 'WHOIS Lookup', count: 1 }],
    platforms: [{ name: 'Web', count: 2 }],
    costs: [{ name: 'Free', count: 1 }],
    countries: [{ name: 'United States', count: 1 }],
    states: [{ name: 'Georgia', count: 1 }],
  },
  workflows: [
    {
      id: 'opsec',
      name: 'Set up a safe research environment',
      audience: 'Everyone',
      guardrail: 'Be lawful',
      resourceCount: 2,
      steps: [{ label: 'Isolate', categories: ['OPSEC & Privacy'], count: 2 }],
    },
  ],
  catalogs: [{ name: 'OSINT Framework', url: 'https://osintframework.com' }],
  ethics: { title: 'Ethics', intro: 'intro', blocks: [] },
  about: { title: 'About', intro: 'intro', blocks: [] },
  buckets: { b00: 2, b01: 1 },
};

const FULL = (r: DsSlimEntry): DsFullEntry => ({
  ...r,
  categories: [r.category ?? ''],
  subcategories: [r.subcategory ?? ''],
  costDetail: r.cost,
  multiPlatform: r.platforms.length > 1,
  platformFlags: [],
  license: 'Check terms',
  citing: 'Cite the source',
  usage: 'Use lawfully',
  lastChecked: '2026-12-02',
  also: [],
  files: null,
  location: null,
  region: null,
  languages: [],
  owner: null,
  city: null,
  countryOfOrigin: null,
  activeSince: null,
  accountRequired: null,
  whatItDoes: 'Does a thing',
  notes: null,
});

const WORKFLOW = {
  id: 'opsec',
  name: 'Set up a safe research environment',
  audience: 'Everyone',
  guardrail: 'Be lawful',
  resourceCount: 2,
  steps: [{ label: 'Isolate', categories: ['OPSEC & Privacy'], count: 2, matches: ['e-1', 'e-2'] }],
};

const FILES: Record<string, unknown> = {
  '/data/digital-selection/index.json': INDEX,
  '/data/digital-selection/entries/index.json': { generatedAt: INDEX.generatedAt, entries: ROWS },
  '/data/digital-selection/entries/buckets/b00.json': { generatedAt: INDEX.generatedAt, entries: ROWS.map(FULL) },
  '/data/digital-selection/workflows/opsec.json': WORKFLOW,
};

beforeEach(() => _resetDigitalSelectionCacheForTests());

describe('digital-selection-manifest', () => {
  it('loads the slim index and caches it', async () => {
    const assets = mockAssets(FILES);
    expect((await loadDigitalSelectionIndex(assets)).source).toBe('Digital Selection');
    await loadDigitalSelectionIndex(assets);
    expect(digitalSelectionCacheStats().index.hits).toBe(1);
  });

  it('throws a helpful error when the index is missing', async () => {
    await expect(loadDigitalSelectionIndex(mockAssets({}))).rejects.toThrow(/sync-digital-selection\.mjs/);
  });

  it('loads the slim entries index and caches it', async () => {
    const assets = mockAssets(FILES);
    expect((await loadDigitalSelectionEntries(assets)).entries).toHaveLength(3);
    await loadDigitalSelectionEntries(assets);
    expect(digitalSelectionCacheStats().entries.hits).toBe(1);
  });

  it('resolves a full entry through its bucket and reuses the cached bucket', async () => {
    const assets = mockAssets(FILES);
    const body = await getDigitalSelectionEntry(assets, 'e-3');
    expect(body?.whatItDoes).toBe('Does a thing');
    expect((await getDigitalSelectionEntry(assets, 'e-1'))?.id).toBe('e-1');
    expect(digitalSelectionCacheStats().buckets.hits).toBe(1);
  });

  it('returns null for an unknown entry id', async () => {
    expect(await getDigitalSelectionEntry(mockAssets(FILES), 'nope')).toBeNull();
  });

  it('filters by section, costGroup and cost', () => {
    expect(filterDigitalSelectionEntries(ROWS, { section: 'records' }).map((r) => r.id)).toEqual(['e-2']);
    expect(filterDigitalSelectionEntries(ROWS, { costGroup: 'open' }).map((r) => r.id)).toEqual(['e-3']);
    expect(filterDigitalSelectionEntries(ROWS, { cost: 'Free' }).map((r) => r.id)).toEqual(['e-1']);
  });

  it('filters by category, subcategory and platform', () => {
    expect(filterDigitalSelectionEntries(ROWS, { category: 'Code Search' }).map((r) => r.id)).toEqual(['e-3']);
    expect(filterDigitalSelectionEntries(ROWS, { subcategory: 'County Records' }).map((r) => r.id)).toEqual(['e-2']);
    expect(filterDigitalSelectionEntries(ROWS, { platform: 'CLI' }).map((r) => r.id)).toEqual(['e-3']);
  });

  it('filters by country and state', () => {
    expect(filterDigitalSelectionEntries(ROWS, { country: 'United Kingdom' }).map((r) => r.id)).toEqual(['e-2']);
    expect(filterDigitalSelectionEntries(ROWS, { state: 'Georgia' }).map((r) => r.id)).toEqual(['e-1']);
  });

  it('matches q case-insensitively across name, category, url and cost', () => {
    expect(filterDigitalSelectionEntries(ROWS, { q: 'recon' })).toHaveLength(1);
    expect(filterDigitalSelectionEntries(ROWS, { q: 'WHOIS' }).map((r) => r.id)).toEqual(['e-1']);
    expect(filterDigitalSelectionEntries(ROWS, { q: 'open-source' }).map((r) => r.id)).toEqual(['e-3']);
    expect(filterDigitalSelectionEntries(ROWS, { q: 'example.org' }).map((r) => r.id)).toEqual(['e-2']);
  });

  it('applies default limit, hard cap and offset', () => {
    expect(filterDigitalSelectionEntries(ROWS)).toHaveLength(3);
    expect(filterDigitalSelectionEntries(ROWS, { limit: 2 })).toHaveLength(2);
    expect(filterDigitalSelectionEntries(ROWS, { limit: 9999 })).toHaveLength(3);
    expect(filterDigitalSelectionEntries(ROWS, { offset: 1, limit: 1 }).map((r) => r.id)).toEqual(['e-2']);
  });

  it('counts the total matches before pagination', () => {
    expect(countDigitalSelectionEntries(ROWS, { costGroup: 'free' })).toBe(1);
    expect(countDigitalSelectionEntries(ROWS, { platform: 'Web' })).toBe(2);
    expect(countDigitalSelectionEntries(ROWS, {})).toBe(3);
  });

  it('loads + caches a workflow body and returns null for unknown ids', async () => {
    const assets = mockAssets(FILES);
    const wf = await loadDigitalSelectionWorkflow(assets, 'opsec');
    expect(wf?.steps[0]?.matches).toEqual(['e-1', 'e-2']);
    await loadDigitalSelectionWorkflow(assets, 'opsec');
    expect(digitalSelectionCacheStats().workflows.hits).toBe(1);
    expect(await loadDigitalSelectionWorkflow(assets, 'missing')).toBeNull();
  });

  it('resets cache stats when _resetDigitalSelectionCacheForTests is called', async () => {
    const assets = mockAssets(FILES);
    await loadDigitalSelectionIndex(assets);
    await loadDigitalSelectionIndex(assets);
    expect(digitalSelectionCacheStats().index.hits).toBe(1);
    _resetDigitalSelectionCacheForTests();
    expect(digitalSelectionCacheStats().index).toEqual({ hits: 0, misses: 0 });
  });
});
