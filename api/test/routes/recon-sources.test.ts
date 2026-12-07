/** Route tests for the recon-sources vertical (manifest reads + proxy guards). */
import { describe, it, expect, vi, afterEach } from 'vitest';
import { Hono } from 'hono';
import type { Env } from '../../src/env';
import { reconSourcesRouter } from '../../src/routes/recon-sources-edge-tools';
import { _resetReconSourcesCacheForTests } from '../../src/lib/recon-sources-manifest';

const INDEX = {
  generatedAt: '2026-12-07T00:00:00.000Z',
  sources: [
    {
      id: 'offensive-agency',
      name: 'offensive.agency API',
      url: 'https://www.offensive.agency/api',
      kind: 'api',
      license: 'Free, no key',
      access: 'live',
      summary: 'Exposed agent hosts',
      tags: ['api'],
    },
  ],
  counts: {
    sources: 1,
    assetDiscoveryEntries: 1,
    assetDiscoveryCategories: 1,
    artexPotHoneypots: 0,
    aiHoneypotDetections: 1,
    offensiveAgencyEndpoints: 0,
    scanmalwareEndpoints: 0,
    osintLinkEntries: 0,
    osintLinkCategories: 0,
    maxintelTools: 0,
    vulnlookupDashboards: 0,
    offensiveAiIntelArticles: 0,
    aitmplComponents: 0,
  },
  assetDiscovery: {
    categories: ['Domain Discovery'],
    entries: [
      {
        name: 'SubFinder',
        url: 'https://github.com/subfinder/subfinder',
        category: 'Domain Discovery',
        description: '',
      },
    ],
  },
  artexPot: { repoUrl: 'https://github.com/NebuSec/ArtexPot', license: 'PolyForm', note: '', honeypots: [] },
  aiHoneypot: {
    feedUrl: 'https://ai-honeypot.reworr.com/feed.xml',
    homeUrl: 'https://ai-honeypot.reworr.com/',
    note: '',
    detections: [
      { title: 'Caught', url: 'https://ai-honeypot.reworr.com/detections/x', date: '2026-12-06', summary: 's' },
    ],
  },
  offensiveAgency: { apiBase: 'https://www.offensive.agency/api/v1', docsUrl: '', attribution: '', endpoints: [] },
  scanmalware: { apiBase: 'https://scanmalware.com/api/v1', docsUrl: '', version: null, endpoints: [], features: [] },
  vulnlookup: { baseUrl: 'https://vulnlookup.ndaal.eu', openapiUrl: '', note: '', dashboards: [] },
  offensiveAiIntel: { sections: [], articles: [] },
  artexSh: { asOf: '2026-12-07', stats: [], links: [] },
  osintLink: { categories: [], entries: [] },
  maxintel: { categories: [], tools: [] },
  aitmpl: { components: [] },
  hackllm: { note: '', pages: [] },
};

function env(): Env {
  return {
    ASSETS: {
      fetch: async () => new Response(JSON.stringify(INDEX), { headers: { 'content-type': 'application/json' } }),
    },
  } as unknown as Env;
}

function app(): Hono<{ Bindings: Env }> {
  const a = new Hono<{ Bindings: Env }>();
  a.route('/api/v1', reconSourcesRouter);
  return a;
}

describe('Recon sources routes', () => {
  afterEach(() => {
    _resetReconSourcesCacheForTests();
    vi.unstubAllGlobals();
  });

  it('serves the index and filters sources', async () => {
    const a = app();
    const index = await a.request('/api/v1/recon-sources/', {}, env());
    expect(index.status).toBe(200);
    const body = (await index.json()) as { counts: { sources: number }; sources: unknown[] };
    expect(body.counts.sources).toBe(1);

    const live = await a.request('/api/v1/recon-sources/sources?access=live', {}, env());
    expect(((await live.json()) as { count: number }).count).toBe(1);
    const mirror = await a.request('/api/v1/recon-sources/sources?access=mirror', {}, env());
    expect(((await mirror.json()) as { count: number }).count).toBe(0);
  });

  it('404s unknown source ids and validates proxy inputs', async () => {
    const a = app();
    expect((await a.request('/api/v1/recon-sources/sources/nope', {}, env())).status).toBe(404);
    expect((await a.request('/api/v1/recon-sources/offensive-agency/hosts/evil%2Fpath', {}, env())).status).toBe(400);
    expect((await a.request('/api/v1/recon-sources/scanmalware/result/not-a-uuid', {}, env())).status).toBe(400);
    expect((await a.request('/api/v1/recon-sources/scanmalware/search', {}, env())).status).toBe(400);
  });

  it('proxies scanmalware recent through fetch', async () => {
    const fetchMock = vi.fn(
      async (_input: unknown) =>
        new Response(JSON.stringify({ results: [], pagination: {} }), {
          headers: { 'content-type': 'application/json' },
        })
    );
    vi.stubGlobal('fetch', fetchMock);
    const res = await app().request('/api/v1/recon-sources/scanmalware/recent?limit=5', {}, env());
    expect(res.status).toBe(200);
    expect(String(fetchMock.mock.calls[0]?.[0])).toContain('scanmalware.com/api/v1/recent?limit=5');
  });

  it('lists detections and asset-discovery entries', async () => {
    const a = app();
    const det = await a.request('/api/v1/recon-sources/detections', {}, env());
    expect(((await det.json()) as { count: number }).count).toBe(1);
    const assets = await a.request('/api/v1/recon-sources/asset-discovery?q=subfinder', {}, env());
    expect(((await assets.json()) as { count: number }).count).toBe(1);
  });
});
