import { describe, it, expect, beforeEach } from 'vitest';
import {
  loadReconSourcesIndex,
  filterReconSources,
  filterNamedLinks,
  getReconSource,
  reconSourcesCacheStats,
  _resetReconSourcesCacheForTests,
  type ReconSourcesIndex,
} from './recon-sources-manifest';

const INDEX = {
  generatedAt: '2026-12-07T00:00:00.000Z',
  sources: [
    {
      id: 'awesome-asset-discovery',
      name: 'Awesome Asset Discovery',
      url: 'https://github.com/redhuntlabs/Awesome-Asset-Discovery',
      kind: 'repo',
      license: 'CC0-1.0',
      access: 'mirror',
      summary: 'Asset discovery tools',
      tags: ['recon'],
    },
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
    sources: 2,
    assetDiscoveryEntries: 2,
    assetDiscoveryCategories: 1,
    artexPotHoneypots: 0,
    aiHoneypotDetections: 1,
    offensiveAgencyEndpoints: 1,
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
        description: 'subdomains',
      },
      { name: 'Amass', url: 'https://github.com/OWASP/Amass', category: 'Domain Discovery', description: 'enum' },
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
  offensiveAgency: {
    apiBase: 'https://www.offensive.agency/api/v1',
    docsUrl: 'https://www.offensive.agency/api',
    attribution: '',
    endpoints: [],
  },
  scanmalware: {
    apiBase: 'https://scanmalware.com/api/v1',
    docsUrl: 'https://scanmalware.com/api-docs',
    version: '1',
    endpoints: [],
    features: [],
  },
  vulnlookup: {
    baseUrl: 'https://vulnlookup.ndaal.eu',
    openapiUrl: 'https://vulnlookup.ndaal.eu/openapi.json',
    note: '',
    dashboards: [],
  },
  offensiveAiIntel: { sections: [], articles: [] },
  artexSh: { asOf: '2026-12-07', stats: [], links: [] },
  osintLink: { categories: [], entries: [] },
  maxintel: { categories: [], tools: [] },
  aitmpl: { components: [] },
  hackllm: { note: '', pages: [] },
} as unknown as ReconSourcesIndex;

beforeEach(() => _resetReconSourcesCacheForTests());

describe('Recon sources manifest', () => {
  it('loads and caches', async () => {
    const assets = {
      fetch: async () => new Response(JSON.stringify(INDEX), { headers: { 'content-type': 'application/json' } }),
    } as unknown as Fetcher;
    const idx = await loadReconSourcesIndex(assets);
    expect(idx.counts.sources).toBe(2);
    expect(reconSourcesCacheStats()).toEqual({ loaded: true, sources: 2 });
  });

  it('filters sources by access, kind and keyword', () => {
    expect(filterReconSources(INDEX, { access: 'live' }).map((s) => s.id)).toEqual(['offensive-agency']);
    expect(filterReconSources(INDEX, { kind: 'repo' }).map((s) => s.id)).toEqual(['awesome-asset-discovery']);
    expect(filterReconSources(INDEX, { q: 'exposed' }).map((s) => s.id)).toEqual(['offensive-agency']);
    expect(getReconSource(INDEX, 'nope')).toBeNull();
  });

  it('filters named links by category and keyword', () => {
    expect(filterNamedLinks(INDEX.assetDiscovery.entries, { q: 'subfinder' }).map((e) => e.name)).toEqual([
      'SubFinder',
    ]);
    expect(filterNamedLinks(INDEX.assetDiscovery.entries, { category: 'domain discovery' })).toHaveLength(2);
    expect(filterNamedLinks(INDEX.assetDiscovery.entries, { limit: 1 })).toHaveLength(1);
  });
});
