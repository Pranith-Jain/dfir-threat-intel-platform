/** Route tests for the Digital Selection vertical (CC BY 4.0 mirror).
 *  Inline fixtures served through a mock ASSETS fetcher — the API vitest
 *  pool (miniflare) cannot read repo-root public/data files from disk, same
 *  pattern as recon-sources.test.ts / breachhouse.test.ts. */
import { describe, it, expect, afterEach } from 'vitest';
import { Hono } from 'hono';
import type { Env } from '../../src/env';
import { digitalSelectionRouter } from '../../src/routes/digital-selection-edge-tools';
import { _resetDigitalSelectionCacheForTests } from '../../src/lib/digital-selection-manifest';

const GENERATED_AT = '2026-12-13T00:00:00.000Z';

const slim = (
  id: string,
  name: string,
  section: string,
  category: string,
  subcategory: string,
  cost: string,
  costGroup: string,
  bucket: string,
  extra: Record<string, unknown> = {}
) => ({
  id,
  name,
  url: `https://example.com/${id}`,
  section,
  category,
  subcategory,
  cost,
  costGroup,
  platforms: [] as string[],
  country: null as string | null,
  state: null as string | null,
  bucket,
  ...extra,
});

const SLIM = [
  slim('t1', 'Example Whois Tool', 'tool', 'Domains & Websites', 'WHOIS Lookup', 'Free', 'free', 'b00'),
  slim('t2', 'Telegram Search', 'tool', 'Social Media', 'Telegram Search', 'Paid', 'paid', 'b00', {
    platforms: ['Telegram'],
  }),
  slim('t3', 'Mystery Tool', 'tool', 'Social Media', 'Social Search', 'Unverified', 'unv', 'b00'),
  slim('gh1', 'Sherlock', 'gh', 'Accounts & People', 'Username Search', 'Open-source', 'open', 'b01'),
  slim('rec1', 'Florida Court Records', 'records', 'Courts & Legal Research', 'Court Records', 'Free', 'free', 'b01', {
    country: 'United States',
    state: 'Florida',
  }),
];

const full = (row: (typeof SLIM)[number]) => ({
  ...row,
  categories: [row.category],
  subcategories: row.subcategory ? [row.subcategory] : [],
  costDetail: row.cost,
  multiPlatform: false,
  platformFlags: [],
  license: 'Proprietary service; check the terms.',
  citing: 'Record the URL and access date.',
  usage: 'Check the terms of use.',
  lastChecked: '2026-12-01',
  also: ['OSINT Framework'],
  files: null,
  location: null,
  region: null,
  languages: ['English'],
  owner: null,
  city: null,
  countryOfOrigin: null,
  activeSince: null,
  accountRequired: null,
  whatItDoes: null,
  notes: null,
});

const WF_OPSEC = {
  id: 'opsec',
  name: 'Set up a safe research environment',
  audience: 'Everyone, before any case',
  guardrail: 'Separate machine first.',
  resourceCount: 2,
  steps: [{ label: 'Private browsing, VPN and Tor', categories: ['OPSEC & Privacy'], matches: ['t1', 't2'] }],
};
const WF_DOMAIN = {
  id: 'domain',
  name: 'Profile a domain or web infrastructure',
  audience: 'CTI, phishing, disinformation sites',
  guardrail: 'Passive lookups only.',
  resourceCount: 1,
  steps: [{ label: 'Registration (WHOIS / RDAP)', categories: [], matches: ['t1'] }],
};

const INDEX = {
  source: 'Digital Selection',
  sourceUrl: 'https://digitalselection.io/',
  license: 'CC BY 4.0 — Digital Selection, curated by Dina Sadek',
  curator: 'Dina Sadek',
  repo: 'dinamsadek/digital-selection',
  upstreamUpdated: '3 Dec 2026',
  generatedAt: GENERATED_AT,
  counts: {
    entries: SLIM.length,
    tools: 4,
    github: 1,
    frameworks: 0,
    records: 1,
    platforms: 0,
    workflows: 2,
    catalogs: 2,
    categories: 3,
    subcategories: 4,
    bySection: { tool: 3, gh: 1, records: 1 },
    byCostGroup: { free: 2, paid: 1, unv: 1, open: 1 },
  },
  modes: {},
  facets: {
    categories: [
      { name: 'Social Media', count: 2 },
      { name: 'Domains & Websites', count: 1 },
      { name: 'Accounts & People', count: 1 },
    ],
    subcategories: [{ name: 'WHOIS Lookup', count: 1 }],
    platforms: [{ name: 'Telegram', count: 1 }],
    costs: [
      { name: 'Free', count: 2 },
      { name: 'Paid', count: 1 },
    ],
    countries: [{ name: 'United States', count: 1 }],
    states: [{ name: 'Florida', count: 1 }],
  },
  workflows: [
    { ...WF_OPSEC, steps: [{ label: WF_OPSEC.steps[0]!.label, categories: ['OPSEC & Privacy'], count: 2 }] },
    { ...WF_DOMAIN, steps: [{ label: WF_DOMAIN.steps[0]!.label, categories: [], count: 1 }] },
  ],
  catalogs: [
    { name: 'OSINT Framework', url: 'https://osintframework.com' },
    { name: 'awesome-osint', url: 'https://github.com/jivoi/awesome-osint' },
  ],
  ethics: { title: 'Ethics, Legal & Licensing', intro: 'Read before you search', blocks: [] },
  about: { title: 'About Digital Selection', intro: 'A curated catalog', blocks: [] },
  buckets: { b00: 3, b01: 2 },
};

const FILES: Record<string, unknown> = {
  '/data/digital-selection/index.json': INDEX,
  '/data/digital-selection/entries/index.json': { generatedAt: GENERATED_AT, entries: SLIM },
  '/data/digital-selection/entries/buckets/b00.json': {
    generatedAt: GENERATED_AT,
    entries: SLIM.filter((e) => e.bucket === 'b00').map(full),
  },
  '/data/digital-selection/entries/buckets/b01.json': {
    generatedAt: GENERATED_AT,
    entries: SLIM.filter((e) => e.bucket === 'b01').map(full),
  },
  '/data/digital-selection/workflows/opsec.json': WF_OPSEC,
  '/data/digital-selection/workflows/domain.json': WF_DOMAIN,
};

function env(): Env {
  return {
    ASSETS: {
      fetch: async (req: Request) => {
        const path = new URL(req.url).pathname;
        const data = FILES[path];
        if (!data) return new Response(null, { status: 404 });
        return new Response(JSON.stringify(data), {
          headers: { 'content-type': 'application/json' },
        });
      },
    },
  } as unknown as Env;
}

function app(): Hono<{ Bindings: Env }> {
  const a = new Hono<{ Bindings: Env }>();
  a.route('/api/v1', digitalSelectionRouter);
  return a;
}

describe('Digital Selection routes', () => {
  afterEach(() => _resetDigitalSelectionCacheForTests());

  it('serves the index summary with counts, facets, workflows and prose', async () => {
    const res = await app().request('/api/v1/digital-selection/', {}, env());
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      source: string;
      license: string;
      counts: { entries: number };
      facets: { categories: unknown[] };
      catalogCount: number;
      workflows: Array<{ id: string }>;
      ethics: { title: string };
      about: { title: string };
    };
    expect(body.source).toBe('Digital Selection');
    expect(body.license).toContain('CC BY 4.0');
    expect(body.counts.entries).toBe(SLIM.length);
    expect(body.facets.categories.length).toBeGreaterThan(0);
    expect(body.catalogCount).toBe(2);
    expect(body.workflows.map((w) => w.id)).toEqual(['opsec', 'domain']);
    expect(body.ethics.title).toContain('Ethics');
    expect(body.about.title).toContain('About');
  });

  it('filters entries by section and applies limit', async () => {
    const res = await app().request('/api/v1/digital-selection/entries?section=records&limit=3', {}, env());
    expect(res.status).toBe(200);
    const body = (await res.json()) as { count: number; total: number; entries: Array<{ section: string }> };
    expect(body.count).toBe(1);
    expect(body.total).toBe(1);
    expect(body.entries.every((e) => e.section === 'records')).toBe(true);

    const paged = (await (
      await app().request('/api/v1/digital-selection/entries?section=tool&limit=2', {}, env())
    ).json()) as { count: number; total: number };
    expect(paged.count).toBe(2);
    expect(paged.total).toBe(3);
  });

  it('filters entries by q and costGroup', async () => {
    const res = await app().request('/api/v1/digital-selection/entries?q=whois&costGroup=free&limit=5', {}, env());
    const body = (await res.json()) as { count: number; entries: Array<{ costGroup: string; name: string }> };
    expect(body.entries.every((e) => e.costGroup === 'free')).toBe(true);
    expect(body.count).toBe(1);
    expect(body.entries[0]?.name).toContain('Whois');
  });

  it('returns a full entry body and 404s an unknown id', async () => {
    const res = await app().request('/api/v1/digital-selection/entries/t1', {}, env());
    expect(res.status).toBe(200);
    const body = (await res.json()) as { id: string; categories: string[]; bucket: string };
    expect(body.id).toBe('t1');
    expect(Array.isArray(body.categories)).toBe(true);
    expect((await app().request('/api/v1/digital-selection/entries/nope', {}, env())).status).toBe(404);
  });

  it('lists workflows and returns a full workflow body, 404 for unknown', async () => {
    const list = await app().request('/api/v1/digital-selection/workflows', {}, env());
    expect(((await list.json()) as { count: number }).count).toBe(2);
    const detail = await app().request('/api/v1/digital-selection/workflows/opsec', {}, env());
    expect(detail.status).toBe(200);
    const body = (await detail.json()) as { id: string; steps: Array<{ matches: string[] }> };
    expect(body.id).toBe('opsec');
    expect(body.steps[0]?.matches.length).toBeGreaterThan(0);
    expect((await app().request('/api/v1/digital-selection/workflows/nope', {}, env())).status).toBe(404);
  });

  it('serves facets, catalogs and the ethics/about prose', async () => {
    const facets = (await (await app().request('/api/v1/digital-selection/facets', {}, env())).json()) as Record<
      string,
      unknown[]
    >;
    expect((facets.categories ?? []).length).toBeGreaterThan(0);
    expect((facets.subcategories ?? []).length).toBeGreaterThan(0);

    const catalogs = (await (await app().request('/api/v1/digital-selection/catalogs', {}, env())).json()) as {
      count: number;
      catalogs: unknown[];
    };
    expect(catalogs.count).toBe(catalogs.catalogs.length);

    const ethics = (await (await app().request('/api/v1/digital-selection/ethics', {}, env())).json()) as {
      title: string;
    };
    expect(ethics.title).toContain('Ethics');
    const about = (await (await app().request('/api/v1/digital-selection/about', {}, env())).json()) as {
      title: string;
    };
    expect(about.title).toContain('About');
  });

  it('reports counts and cache stats', async () => {
    await app().request('/api/v1/digital-selection/', {}, env());
    const res = await app().request('/api/v1/digital-selection/stats', {}, env());
    const body = (await res.json()) as { counts: { entries: number }; cache: { index: { misses: number } } };
    expect(body.counts.entries).toBe(SLIM.length);
    expect(body.cache.index).toBeDefined();
  });
});
