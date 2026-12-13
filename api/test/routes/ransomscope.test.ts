/** Route tests for the RansomScope TLP:CLEAR mirror. */
import { describe, it, expect, afterEach } from 'vitest';
import { Hono } from 'hono';
import type { Env } from '../../src/env';
import { ransomScopeRouter } from '../../src/routes/ransomscope-edge-tools';
import { _resetRansomScopeCacheForTests } from '../../src/lib/ransomscope-manifest';

const INDEX = {
  generatedAt: '2026-12-13T00:00:00.000Z',
  upstream: {
    site: 'https://ransomscope.com',
    stixBundle: 'https://ransomscope.com/api/public/stix/bundle',
    taxiiDiscovery: 'https://ransomscope.com/api/public/taxii2/',
    rss: 'https://ransomscope.com/feed.xml',
    licence: 'TLP:CLEAR',
    terms: 'https://ransomscope.com/terms',
    methodology: 'https://ransomscope.com/methodology',
    sourcePolicy: [{ source: 'ransomware.live', status: 'Restricted', redistribution: 'none' }],
  },
  counts: { groups: 1, victims: 1, iocs: 2, cves: 1, detections: 1, techniques: 1, changelog: 1 },
  groups: [
    {
      id: 'g1',
      type: 'intrusion-set',
      name: 'Play',
      slug: 'play',
      aliases: [],
      description: '',
      confidence: 90,
      url: 'https://ransomscope.com/groups/play',
    },
  ],
  techniqueIndex: [
    {
      id: 't1',
      techniqueId: 'T1486',
      name: 'Data Encrypted for Impact',
      tactic: 'impact',
      url: 'https://attack.mitre.org',
    },
  ],
  cveSample: [],
  iocSample: [],
  detectionSample: [],
  changelog: [
    {
      id: 'c1',
      title: 'Feed updated',
      category: 'ioc',
      published: '2026-12-13',
      url: 'https://ransomscope.com/changelog',
      summary: '',
    },
  ],
  notes: ['restricted records withheld upstream'],
};

const SHARDS: Record<string, unknown> = {
  '/data/ransomscope/groups.json': { groups: INDEX.groups },
  '/data/ransomscope/victims.json': { victims: [{ id: 'v1', name: 'Acme', groupName: 'Play' }] },
  '/data/ransomscope/iocs.json': {
    iocs: [
      {
        id: 'i1',
        type: 'domain',
        value: 'evil.example',
        pattern: '',
        firstSeen: null,
        confidence: 80,
        created: null,
        groupId: 'g1',
        groupName: 'Play',
        url: 'https://ransomscope.com/iocs',
        sourceUrl: null,
      },
      {
        id: 'i2',
        type: 'sha256',
        value: 'a'.repeat(64),
        pattern: '',
        firstSeen: null,
        confidence: 80,
        created: null,
        groupId: null,
        groupName: null,
        url: 'https://ransomscope.com/iocs',
        sourceUrl: null,
      },
    ],
  },
  '/data/ransomscope/cves.json': {
    cves: [
      {
        id: 'cve1',
        cveId: 'CVE-2026-0001',
        description: 'x',
        vendor: 'linux',
        product: 'kernel',
        url: 'https://nvd.nist.gov',
        scopeUrl: 'https://ransomscope.com/cves',
        created: null,
        modified: null,
      },
    ],
  },
  '/data/ransomscope/detections.json': {
    detections: [
      {
        id: 'd1',
        name: 'Hunt',
        ruleType: 'kql',
        labels: [],
        logic: '',
        confidence: 80,
        created: null,
        groupId: 'g1',
        groupName: 'Play',
        url: 'https://ransomscope.com/detections',
      },
    ],
  },
  '/data/ransomscope/techniques.json': {
    techniques: [
      {
        id: 't1',
        techniqueId: 'T1486',
        name: 'Data Encrypted for Impact',
        tactic: 'impact',
        description: '',
        usedBy: ['Play'],
        url: 'https://attack.mitre.org',
      },
    ],
  },
  '/data/ransomscope/changelog.json': { changelog: INDEX.changelog },
};

function env(): Env {
  return {
    ASSETS: {
      fetch: async (req: Request) => {
        const path = new URL(req.url).pathname;
        const data = path === '/data/ransomscope/index.json' ? INDEX : SHARDS[path];
        if (!data) return new Response(null, { status: 404 });
        return new Response(JSON.stringify(data), { headers: { 'content-type': 'application/json' } });
      },
    },
  } as unknown as Env;
}
const app = () => {
  const a = new Hono<{ Bindings: Env }>();
  a.route('/api/v1', ransomScopeRouter);
  return a;
};

describe('RansomScope routes', () => {
  afterEach(() => _resetRansomScopeCacheForTests());

  it('serves the index with licence and source policy', async () => {
    const res = await app().request('/api/v1/ransomscope/', {}, env());
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.counts).toMatchObject({ iocs: 2, cves: 1 });
    expect(JSON.stringify(body.upstream)).toContain('Restricted');
  });

  it('serves filtered and single groups', async () => {
    expect((await app().request('/api/v1/ransomscope/groups?q=play', {}, env())).status).toBe(200);
    const one = await app().request('/api/v1/ransomscope/groups?slug=play', {}, env());
    expect(one.status).toBe(200);
    expect(((await one.json()) as { group: { name: string } }).group.name).toBe('Play');
    expect((await app().request('/api/v1/ransomscope/groups?slug=nope', {}, env())).status).toBe(404);
  });

  it('serves victims, iocs, cves, detections, techniques and changelog', async () => {
    for (const path of ['victims', 'iocs', 'cves', 'detections', 'techniques', 'changelog']) {
      const res = await app().request(`/api/v1/ransomscope/${path}`, {}, env());
      expect(res.status, path).toBe(200);
    }
    const filtered = await app().request('/api/v1/ransomscope/iocs?type=domain', {}, env());
    expect(((await filtered.json()) as { returned: number }).returned).toBe(1);
  });

  it('serves stats with cache state', async () => {
    const res = await app().request('/api/v1/ransomscope/stats', {}, env());
    expect(res.status).toBe(200);
    expect(((await res.json()) as { cache: { indexLoaded: boolean } }).cache.indexLoaded).toBe(true);
  });
});
