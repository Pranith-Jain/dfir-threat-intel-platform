import { describe, it, expect, beforeEach } from 'vitest';
import {
  loadRansomScopeIndex,
  loadRscGroups,
  loadRscIocs,
  loadRscCves,
  loadRscDetections,
  loadRscVictims,
  loadRscTechniques,
  loadRscChangelog,
  filterRscRows,
  getRscGroup,
  ransomScopeCacheStats,
  _resetRansomScopeCacheForTests,
  type RansomScopeIndex,
  type RscGroup,
  type RscIoc,
} from './ransomscope-manifest';

function mockAssets(files: Record<string, unknown>): Fetcher {
  return {
    fetch: async (req: Request) => {
      const data = files[new URL(req.url).pathname];
      if (data === undefined) return new Response(null, { status: 404 });
      return new Response(JSON.stringify(data), { headers: { 'content-type': 'application/json' } });
    },
  } as unknown as Fetcher;
}

const group = (name: string, slug: string): RscGroup => ({
  id: `group--${slug}`,
  type: 'intrusion-set',
  name,
  slug,
  aliases: [],
  description: '',
  confidence: 90,
  url: `https://ransomscope.com/groups/${slug}`,
});
const ioc = (value: string, type: string, groupName: string): RscIoc => ({
  id: `indicator--${value}`,
  type,
  value,
  pattern: '',
  firstSeen: null,
  confidence: 80,
  created: null,
  groupId: null,
  groupName,
  url: 'https://ransomscope.com/iocs',
  sourceUrl: null,
});
const INDEX: RansomScopeIndex = {
  generatedAt: '2026-12-13T00:00:00Z',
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
  counts: { groups: 1, iocs: 2, cves: 1, detections: 1, victims: 1, techniques: 1, changelog: 1 },
  groups: [group('Play', 'play')],
  techniqueIndex: [
    {
      id: 'attack-pattern--1',
      techniqueId: 'T1486',
      name: 'Data Encrypted for Impact',
      tactic: 'impact',
      url: 'https://attack.mitre.org/techniques/T1486/',
    },
  ],
  cveSample: [],
  iocSample: [],
  detectionSample: [],
  changelog: [
    {
      id: 'a',
      title: 'Feed updated',
      category: 'ioc',
      published: '2026-12-13',
      url: 'https://ransomscope.com/changelog',
      summary: '',
    },
  ],
  notes: ['restricted-source records withheld'],
};

const ASSETS = mockAssets({
  '/data/ransomscope/index.json': INDEX,
  '/data/ransomscope/groups.json': { groups: INDEX.groups },
  '/data/ransomscope/victims.json': { victims: [{ id: 'v1', name: 'Acme', groupName: 'Play' }] },
  '/data/ransomscope/iocs.json': {
    iocs: [ioc('evil.example', 'domain', 'Play'), ioc('a'.repeat(64), 'sha256', 'LockBit')],
  },
  '/data/ransomscope/cves.json': {
    cves: [
      {
        id: 'v1',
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
        groupId: null,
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
});

describe('ransomscope manifest', () => {
  beforeEach(() => _resetRansomScopeCacheForTests());

  it('loads and caches the slim index', async () => {
    expect(await loadRansomScopeIndex(ASSETS)).toEqual(INDEX);
    expect(await loadRansomScopeIndex(ASSETS)).toEqual(INDEX);
    expect(ransomScopeCacheStats().indexLoaded).toBe(true);
    expect(ransomScopeCacheStats().indexAgeMs).not.toBeNull();
  });

  it('reports the build script when the index is missing', async () => {
    await expect(loadRansomScopeIndex(mockAssets({}))).rejects.toThrow(/build-ransomscope-manifest\.mjs/);
  });

  it('loads each shard with LRU caching', async () => {
    expect(await loadRscGroups(ASSETS)).toHaveLength(1);
    expect(await loadRscIocs(ASSETS)).toHaveLength(2);
    expect(await loadRscCves(ASSETS)).toHaveLength(1);
    expect(await loadRscDetections(ASSETS)).toHaveLength(1);
    expect(await loadRscVictims(ASSETS)).toHaveLength(1);
    expect(await loadRscTechniques(ASSETS)).toHaveLength(1);
    expect(await loadRscChangelog(ASSETS)).toHaveLength(1);
    await loadRscGroups(ASSETS);
    expect(ransomScopeCacheStats().hits).toBeGreaterThan(0);
    expect(ransomScopeCacheStats().shards).toBe(7);
  });

  it('filters rows by q, type and group', async () => {
    const iocs = await loadRscIocs(ASSETS);
    expect(filterRscRows(iocs, { q: 'evil.example' })).toHaveLength(1);
    expect(filterRscRows(iocs, { type: 'domain' })).toHaveLength(1);
    expect(filterRscRows(iocs, { group: 'lockbit' })).toHaveLength(1);
    expect(filterRscRows(iocs, { q: 'nomatch' })).toHaveLength(0);
    expect(filterRscRows(iocs, { limit: 1 })).toHaveLength(1);
  });

  it('finds groups by slug, id and name', async () => {
    const groups = await loadRscGroups(ASSETS);
    expect(getRscGroup(groups, 'play')?.name).toBe('Play');
    expect(getRscGroup(groups, 'group--play')?.name).toBe('Play');
    expect(getRscGroup(groups, 'PLAY')?.name).toBe('Play');
    expect(getRscGroup(groups, 'nope')).toBeNull();
  });

  it('resets all caches', async () => {
    await loadRansomScopeIndex(ASSETS);
    await loadRscIocs(ASSETS);
    _resetRansomScopeCacheForTests();
    expect(ransomScopeCacheStats()).toMatchObject({ indexLoaded: false, shards: 0, hits: 0, misses: 0 });
  });
});
