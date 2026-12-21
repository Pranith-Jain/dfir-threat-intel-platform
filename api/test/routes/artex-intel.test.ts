/** Route tests for the ARTEX Intel IOC feed (intel-sauron-ai/artex_intel). */
import { describe, it, expect, afterEach } from 'vitest';
import { Hono } from 'hono';
import type { Env } from '../../src/env';
import { artexIntelRouter } from '../../src/routes/artex-intel-edge-tools';
import { _resetArtexIntelCacheForTests } from '../../src/lib/artex-intel-manifest';

const INDEX = {
  generatedAt: '2026-12-21T00:00:00.000Z',
  upstream: {
    repo: 'intel-sauron-ai/artex_intel',
    repoUrl: 'https://github.com/intel-sauron-ai/artex_intel',
    license: 'MIT',
    csvUrl: 'https://example.com/artex_iocs.csv',
    sourcesUrl: 'https://example.com/sources.csv',
    reportsUrl: 'https://example.com/reports.json',
    coverageUrl: 'https://example.com/coverage.json',
    refresh: 'every 6h',
    caveat: 'A match is a lead for investigation, not a blocklist verdict.',
  },
  stats: {
    total: 3,
    byType: { domain: 2, ipv4: 1 },
    byPriority: { P1: 1, P2: 1, P3: 1 },
    bySource: { SIG: 2, TAL: 1 },
    attackTechniques: ['T1071', 'T1095'],
    withAttack: 2,
    withReported: 1,
    withReviewBy: 0,
    snapshots: ['2026-12-20'],
    latestSnapshot: '2026-12-20',
    sourceCount: 2,
  },
  coverage: { unique: 3, priorities: { P1: 1, P2: 1, P3: 1 } },
  reports: { SIG: 'https://example.com/report-sig' },
  sources: [
    { id: 'SIG', description: 'CISA Sigma', url: 'https://example.com/sig', lookupValues: 3, contextValues: 1 },
    { id: 'TAL', description: 'Cisco Talos', url: 'https://example.com/tal', lookupValues: 2, contextValues: 0 },
  ],
};

const IOCS = [
  {
    indicator: 'bloonspace.com',
    type: 'domain',
    priority: 'P1',
    context: 'FOG0003 ZQAgent C2',
    attack: ['T1095'],
    sourceId: 'S6 SIG',
    sourceIds: ['S6', 'SIG'],
    sourceUrl: 'https://example.com/source',
    reported: '2026-10-29',
    reviewBy: '',
    snapshot: '2026-12-20',
  },
  {
    indicator: '106.55.34.199',
    type: 'ipv4',
    priority: 'P3',
    context: 'Infrastructure inventory only',
    attack: ['T1595'],
    sourceId: 'TAL',
    sourceIds: ['TAL'],
    sourceUrl: 'https://example.com/tal',
    reported: '',
    reviewBy: '',
    snapshot: '2026-12-20',
  },
  {
    indicator: 'nginxmysql.com',
    type: 'domain',
    priority: 'P2',
    context: 'C2 domain',
    attack: ['T1071'],
    sourceId: 'SIG',
    sourceIds: ['SIG'],
    sourceUrl: 'https://example.com/sig',
    reported: '',
    reviewBy: '2026-12-31',
    snapshot: '2026-12-20',
  },
];

function env(): Env {
  return {
    ASSETS: {
      fetch: async (req: Request) => {
        const path = new URL(req.url).pathname;
        const data = path.includes('/iocs.json') ? IOCS : INDEX;
        return new Response(JSON.stringify(data), { headers: { 'content-type': 'application/json' } });
      },
    },
  } as unknown as Env;
}

function app(): Hono<{ Bindings: Env }> {
  const a = new Hono<{ Bindings: Env }>();
  a.route('/api/v1', artexIntelRouter);
  return a;
}

describe('ARTEX Intel routes', () => {
  afterEach(() => _resetArtexIntelCacheForTests());

  it('serves the index with upstream licence and caveat', async () => {
    const res = await app().request('/api/v1/artex-intel/', {}, env());
    expect(res.status).toBe(200);
    const body = (await res.json()) as { upstream: { license: string; caveat: string }; stats: { total: number } };
    expect(body.upstream.license).toBe('MIT');
    expect(body.upstream.caveat).toContain('lead for investigation');
    expect(body.stats.total).toBe(3);
  });

  it('filters iocs by type, priority, source and attack', async () => {
    const byType = (await (await app().request('/api/v1/artex-intel/iocs?type=ipv4', {}, env())).json()) as {
      returned: number;
      iocs: Array<{ indicator: string }>;
    };
    expect(byType.returned).toBe(1);
    expect(byType.iocs[0]?.indicator).toBe('106.55.34.199');

    const byPriority = (await (await app().request('/api/v1/artex-intel/iocs?priority=P1', {}, env())).json()) as {
      returned: number;
      iocs: Array<{ indicator: string }>;
    };
    expect(byPriority.returned).toBe(1);
    expect(byPriority.iocs[0]?.indicator).toBe('bloonspace.com');

    const bySource = (await (await app().request('/api/v1/artex-intel/iocs?source=sig', {}, env())).json()) as {
      returned: number;
    };
    expect(bySource.returned).toBe(2);

    const byAttack = (await (await app().request('/api/v1/artex-intel/iocs?attack=T1', {}, env())).json()) as {
      returned: number;
    };
    expect(byAttack.returned).toBe(3);

    const byQ = (await (await app().request('/api/v1/artex-intel/iocs?q=zqagent', {}, env())).json()) as {
      returned: number;
      iocs: Array<{ indicator: string }>;
    };
    expect(byQ.returned).toBe(1);
    expect(byQ.iocs[0]?.indicator).toBe('bloonspace.com');
  });

  it('supports exact indicator lookup with caveat and misses', async () => {
    const hit = (await (await app().request('/api/v1/artex-intel/lookup?value=BLOONSPACE.COM', {}, env())).json()) as {
      match: boolean;
      count: number;
      caveat: string;
      matches: Array<{ priority: string }>;
    };
    expect(hit.match).toBe(true);
    expect(hit.count).toBe(1);
    expect(hit.matches[0]?.priority).toBe('P1');
    expect(hit.caveat).toContain('lead for investigation');

    const miss = (await (await app().request('/api/v1/artex-intel/lookup?value=example.org', {}, env())).json()) as {
      match: boolean;
      count: number;
    };
    expect(miss.match).toBe(false);
    expect(miss.count).toBe(0);

    const bad = await app().request('/api/v1/artex-intel/lookup', {}, env());
    expect(bad.status).toBe(400);
  });

  it('returns the source register with report links and stats', async () => {
    const sources = (await (await app().request('/api/v1/artex-intel/sources', {}, env())).json()) as {
      count: number;
      sources: Array<{ id: string; reportUrl: string | null }>;
    };
    expect(sources.count).toBe(2);
    expect(sources.sources.find((s) => s.id === 'SIG')?.reportUrl).toBe('https://example.com/report-sig');
    expect(sources.sources.find((s) => s.id === 'TAL')?.reportUrl).toBeNull();

    const stats = (await (await app().request('/api/v1/artex-intel/stats', {}, env())).json()) as {
      stats: { total: number };
      coverage: { unique: number };
    };
    expect(stats.stats.total).toBe(3);
    expect(stats.coverage.unique).toBe(3);
  });
});
