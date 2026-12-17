/**
 * Route tests for the unified Ransomware Intelligence surface
 * (/api/v1/ransomware-intel/*). Static manifests are served from a stubbed
 * env.ASSETS map; the cron-warmed recent payload is exercised through the
 * real Cache API when available and always via the pure lib builders.
 */
import { describe, it, expect, afterEach } from 'vitest';
import { Hono } from 'hono';
import type { Env } from '../../src/env';
import { ransomwareIntelRouter } from '../../src/routes/ransomware-intel';
import { RANSOMWARE_LASTGOOD_KV_KEY } from '../../src/routes/ransomware-recent';
import { _resetBwCacheForTests } from '../../src/lib/breach-watch-manifest';
import { _resetRansomwareGroupsCacheForTests } from '../../src/lib/ransomware-groups-manifest';
import { _resetBreachHouseCacheForTests } from '../../src/lib/breachhouse-manifest';
import { _resetRansomScopeCacheForTests } from '../../src/lib/ransomscope-manifest';
import { buildOverview, summarizeLive, type RecentPayload } from '../../src/lib/ransomware-intel';

const NOW = Date.now();
const isoDaysAgo = (n: number) => new Date(NOW - n * 24 * 3600 * 1000).toISOString();

const BH_ROW = (id: string, target: string, group: string, country: string, sector: string, kind: string) => ({
  id,
  target,
  group,
  country,
  sector,
  sectorSlug: sector.toLowerCase(),
  leakStatus: kind === 'victims' ? 'leaked' : null,
  discovered: isoDaysAgo(1).slice(0, 10),
  url: `https://breach.house/${kind}/${id}`,
});

const BW_INDEX = {
  source: 'test-trackers',
  license: 'CC0',
  replicatedAt: isoDaysAgo(0),
  lastSyncedAt: isoDaysAgo(0),
  counts: { breaches: 3, groups: 2, categories: 2 },
  categories: [
    { key: 'ransomware', label: 'Ransomware', count: 2 },
    { key: 'data_breach', label: 'Data breach', count: 1 },
  ],
  groups: [
    { name: 'Akira', count: 2, topCategory: 'ransomware' },
    { name: 'Play', count: 1, topCategory: 'ransomware' },
  ],
  breachIndex: [
    {
      slug: 'acme-akira-1',
      title: 'Acme Corp',
      group: 'akira',
      discovered: isoDaysAgo(1),
      category: 'ransomware',
      severity: 'critical',
      country: 'US',
      sizeBytes: 1024,
    },
    {
      slug: 'beta-play-2',
      title: 'Beta GmbH',
      group: 'play',
      discovered: isoDaysAgo(2),
      category: 'ransomware',
      severity: 'high',
      country: 'DE',
      sizeBytes: 2048,
    },
    {
      slug: 'gamma-leak-3',
      title: 'Gamma DB',
      group: 'unknown',
      discovered: isoDaysAgo(3),
      category: 'data_breach',
      severity: 'medium',
      country: 'FR',
      sizeBytes: 512,
    },
  ],
};

const RG_INDEX = {
  source: 'test-directory',
  sourceUrl: 'https://example.invalid/directory',
  license: 'test-license',
  syncedAt: isoDaysAgo(0),
  builtAt: isoDaysAgo(0),
  counts: { groups: 2, sites_up: 1, active_week: 1, profiled: 1, with_activity: 2 },
  groups: [
    {
      slug: 'akira',
      name: 'Akira',
      victims_7d: 5,
      victims_total: 100,
      last_seen: isoDaysAgo(1),
      origins: ['ransomlook'],
      online: false,
      mirrors: 1,
      up_mirrors: 0,
      has_profile: true,
      blurb: 'Double extortion.',
      shard: 0,
    },
    {
      slug: 'clop',
      name: 'Clop',
      victims_7d: 9,
      victims_total: 400,
      last_seen: isoDaysAgo(0),
      origins: ['ransomlook'],
      online: true,
      mirrors: 2,
      up_mirrors: 2,
      has_profile: false,
      blurb: 'MOVEit crew.',
    },
  ],
  recent: ['clop', 'akira'],
};

const RG_AKIRA_BODY = {
  ...RG_INDEX.groups[0],
  meta: 'Akira meta (abridged)',
  meta_source: 'Test profile (abridged)',
  mirrors_detail: [{ fqdn: 'akiraxyz.onion', title: null, available: false, updated: isoDaysAgo(1), version: 3 }],
  victims_sample: [
    { victim: 'Acme Corp', discovered: isoDaysAgo(1), origin: 'ransomlook', source_url: 'https://example.invalid/' },
  ],
  source_urls: { ransomlook: 'https://example.invalid/akira', ransomware_live: 'https://example.invalid/' },
};

const BH_VICTIMS = [
  BH_ROW('a', 'acme.com', 'Play', 'US', 'IT', 'victims'),
  BH_ROW('b', 'beta.io', 'LockBit', 'DE', 'Finance', 'victims'),
];

const BH_INDEX = {
  generatedAt: isoDaysAgo(0),
  upstream: {
    site: 'https://breach.house',
    robots: 'https://breach.house/robots.txt',
    licence: 'All rights reserved — metadata-only mirror',
    apiAccess: 'Public HTML only',
    disclaimer: 'https://breach.house/disclaimer',
    pages: { home: 'https://breach.house/' },
  },
  counts: { victims: 2, groups: 3, sectors: 2, countries: 2, breaches: 1, leads: 1, stealers: 1 },
  notes: ['No gated content'],
  victims: BH_VICTIMS,
  groups: [
    {
      slug: 'play',
      name: 'Play',
      targets: 159,
      recent: isoDaysAgo(0).slice(0, 10),
      url: 'https://breach.house/groups/play',
    },
    {
      slug: 'lockbit',
      name: 'LockBit',
      targets: 80,
      recent: isoDaysAgo(3).slice(0, 10),
      url: 'https://breach.house/groups/lockbit',
    },
    {
      slug: 'akira',
      name: 'Akira',
      targets: 40,
      recent: isoDaysAgo(2).slice(0, 10),
      url: 'https://breach.house/groups/akira',
    },
  ],
  sectors: [
    { slug: 'it', name: 'IT', victims: 100, url: 'https://breach.house/category/it' },
    { slug: 'finance', name: 'Finance', victims: 50, url: 'https://breach.house/category/finance' },
  ],
  countries: [
    {
      code: 'US',
      name: 'United States',
      ransomware: 10,
      breaches: 2,
      leads: 0,
      total: 12,
      url: 'https://breach.house/country/US',
    },
    {
      code: 'DE',
      name: 'Germany',
      ransomware: 4,
      breaches: 1,
      leads: 0,
      total: 5,
      url: 'https://breach.house/country/DE',
    },
  ],
  breaches: [BH_ROW('c', 'db.zip', 'NEW MIX', 'CL', 'IT', 'breaches')],
  leads: [BH_ROW('d', 'p_lead.csv', 'formaceft_db', 'US', 'IT', 'leads')],
  stealers: [BH_ROW('e', 'logs.zip', 'boxed.pw', 'US', 'IT', 'stealers')],
};

const RSC_INDEX = {
  generatedAt: isoDaysAgo(0),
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
  counts: { groups: 1, victims: 1, iocs: 2, cves: 1, detections: 1, techniques: 1, changelog: 0 },
  groups: [
    {
      id: 'g1',
      type: 'intrusion-set',
      name: 'Play',
      slug: 'play',
      aliases: ['play-ransom'],
      description: 'Play ransomware group.',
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
      url: 'https://attack.mitre.org/techniques/T1486/',
    },
  ],
  cveSample: [],
  iocSample: [],
  detectionSample: [],
  changelog: [],
  notes: ['restricted records withheld upstream'],
};

const RSC_SHARDS: Record<string, unknown> = {
  '/data/ransomscope/groups.json': { groups: RSC_INDEX.groups },
  '/data/ransomscope/victims.json': {
    victims: [
      {
        id: 'v1',
        name: 'Acme',
        kind: 'victim',
        description: 'Play leak-site victim',
        url: 'https://ransomscope.com/victims/v1',
        groupId: 'g1',
        groupName: 'Play',
        firstSeen: isoDaysAgo(2),
        lastSeen: isoDaysAgo(1),
        sightingCount: 1,
      },
    ],
  },
  '/data/ransomscope/iocs.json': {
    iocs: [
      {
        id: 'i1',
        type: 'domain',
        value: 'evil.example',
        pattern: '[domain-name:value = "evil.example"]',
        firstSeen: isoDaysAgo(2),
        confidence: 80,
        created: isoDaysAgo(2),
        groupId: 'g1',
        groupName: 'Play',
        url: 'https://ransomscope.com/iocs/i1',
        sourceUrl: 'https://threatfox.abuse.ch/ioc/1',
      },
      {
        id: 'i2',
        type: 'sha256',
        value: 'a'.repeat(64),
        pattern: '[file:hashes.SHA256 = "aaaa"]',
        firstSeen: isoDaysAgo(3),
        confidence: 70,
        created: isoDaysAgo(3),
        groupId: null,
        groupName: null,
        url: 'https://ransomscope.com/iocs/i2',
        sourceUrl: null,
      },
    ],
  },
  '/data/ransomscope/cves.json': {
    cves: [
      {
        id: 'c1',
        cveId: 'CVE-2026-0001',
        description: 'Acme Widget RCE exploited by Play.',
        vendor: 'Acme',
        product: 'Widget',
        url: 'https://ransomscope.com/cves/CVE-2026-0001',
        scopeUrl: 'https://ransomscope.com/cves',
        created: isoDaysAgo(4),
        modified: isoDaysAgo(1),
      },
    ],
  },
  '/data/ransomscope/detections.json': {
    detections: [
      {
        id: 'd1',
        name: 'Detect Play encryption',
        ruleType: 'kql',
        labels: ['ransomware', 'impact'],
        logic: 'DeviceFileEvents | where ActionType == "FileEncrypted"',
        confidence: 85,
        created: isoDaysAgo(3),
        groupId: 'g1',
        groupName: 'Play',
        url: 'https://ransomscope.com/detections/d1',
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
        description: 'Adversaries encrypt data to extort.',
        usedBy: ['Play'],
        url: 'https://attack.mitre.org/techniques/T1486/',
      },
    ],
  },
};

const SHARDS: Record<string, unknown> = {
  '/data/breach-watch/index.json': BW_INDEX,
  '/data/ransomware-groups/index.json': RG_INDEX,
  '/data/ransomware-groups/groups/shard-0000.json': { akira: RG_AKIRA_BODY },
  '/data/breachhouse/index.json': BH_INDEX,
  '/data/breachhouse/victims.json': { victims: BH_VICTIMS },
  '/data/breachhouse/groups.json': { groups: BH_INDEX.groups },
  '/data/breachhouse/breaches.json': { breaches: BH_INDEX.breaches },
  '/data/breachhouse/leads.json': { leads: BH_INDEX.leads },
  '/data/breachhouse/stealers.json': { stealers: BH_INDEX.stealers },
  '/data/breachhouse/sectors.json': { sectors: BH_INDEX.sectors },
  '/data/breachhouse/countries.json': { countries: BH_INDEX.countries },
  '/data/ransomscope/index.json': RSC_INDEX,
  ...RSC_SHARDS,
};

function env(extra: Record<string, unknown> = {}): Env {
  return {
    ASSETS: {
      fetch: async (req: Request) => {
        const path = new URL(req.url).pathname;
        const data = SHARDS[path];
        if (!data) return new Response(null, { status: 404 });
        return new Response(JSON.stringify(data), { headers: { 'content-type': 'application/json' } });
      },
    },
    ...extra,
  } as unknown as Env;
}

const app = () => {
  const a = new Hono<{ Bindings: Env }>();
  a.route('/api/v1', ransomwareIntelRouter);
  return a;
};

const getJson = async (path: string, e: Env = env()) => {
  const res = await app().request(path, {}, e);
  return { status: res.status, body: (await res.json()) as Record<string, unknown>, headers: res.headers };
};

const LIVE_PAYLOAD: RecentPayload = {
  generated_at: isoDaysAgo(0),
  source: 'test-live-feed',
  count: 2,
  groups: [
    { group: 'Play', count: 1 },
    { group: 'Akira', count: 1 },
  ],
  sectors: [
    { sector: 'Healthcare', count: 1, pct: 50 },
    { sector: 'IT', count: 1, pct: 50 },
  ],
  victims: [
    {
      victim: 'Live Health Co',
      group: 'Play',
      discovered: isoDaysAgo(1),
      source_url: 'https://example.invalid/live-1',
      sector: 'Healthcare',
      origin: 'test-live',
      country: 'US',
    },
    {
      victim: 'Live Tech Co',
      group: 'Akira',
      discovered: isoDaysAgo(2),
      source_url: 'https://example.invalid/live-2',
      sector: 'IT',
      origin: 'test-live',
      country: 'DE',
    },
  ],
};

describe('ransomware-intel routes', () => {
  afterEach(() => {
    _resetBwCacheForTests();
    _resetRansomwareGroupsCacheForTests();
    _resetBreachHouseCacheForTests();
    _resetRansomScopeCacheForTests();
  });

  it('serves a merged overview with KPI counts and top lists', async () => {
    const { status, body } = await getJson('/api/v1/ransomware-intel/');
    expect(status).toBe(200);
    const counts = body.counts as Record<string, number>;
    expect(counts.victims).toBe(500); // 100 akira + 400 clop directory totals
    expect(counts.victims7d).toBe(14); // 5 akira + 9 clop
    expect(counts.groups).toBe(2);
    expect(counts.groupsOnline).toBe(1);
    expect(counts.breaches).toBe(3);
    expect(counts.breachHouseCountries).toBe(2);
    expect(counts.breachHouseSectors).toBe(2);
    expect(counts.iocs).toBe(2);
    expect(counts.techniques).toBe(1);
    expect(counts.cves).toBe(1);
    expect(counts.liveVictims).toBe(0);
    const live = body.live as { available: boolean; count: number };
    expect(live.available).toBe(false);
    const topGroups = body.topGroups as Array<{ group: string; count: number; victimsTotal: number }>;
    expect(topGroups[0]!.group).toBe('Akira');
    expect(topGroups[0]!.count).toBe(2);
    expect(topGroups[0]!.victimsTotal).toBe(100);
    const topCountries = body.topCountries as Array<{ code: string; total: number; breachWatch: number }>;
    expect(topCountries[0]!.code).toBe('US');
    expect(topCountries[0]!.total).toBe(12);
    expect(topCountries[0]!.breachWatch).toBe(1);
    const topIndustries = body.topIndustries as Array<{ name: string; victims: number }>;
    expect(topIndustries[0]!.name).toBe('IT');
    expect(topIndustries[0]!.victims).toBe(100);
    const recentBreaches = body.recentBreaches as Array<{ slug: string }>;
    expect(recentBreaches[0]!.slug).toBe('acme-akira-1');
    expect((body.breachTrend as unknown[]).length).toBeGreaterThan(0);
  });

  it('merges victims across sources and filters by source/group/q', async () => {
    const all = await getJson('/api/v1/ransomware-intel/victims');
    expect(all.status).toBe(200);
    expect(all.body.total).toBe(3); // 2 breachhouse + 1 ransomscope (+0 live without cache)
    expect((all.body.counts as Record<string, number>).breachhouse).toBe(2);
    expect((all.body.counts as Record<string, number>).ransomscope).toBe(1);

    const bh = await getJson('/api/v1/ransomware-intel/victims?source=breachhouse');
    expect(bh.body.total).toBe(2);
    const play = await getJson('/api/v1/ransomware-intel/victims?group=play');
    expect((play.body.victims as Array<{ group: string }>).every((v) => /play/i.test(v.group ?? ''))).toBe(true);
    const q = await getJson('/api/v1/ransomware-intel/victims?q=beta');
    expect(q.body.total).toBe(1);
    expect((q.body.victims as Array<{ victim: string }>)[0]!.victim).toBe('beta.io');
    const days = await getJson('/api/v1/ransomware-intel/victims?days=1');
    expect(days.status).toBe(200);
  });

  it('merges the group directory across sources and serves rich detail', async () => {
    const list = await getJson('/api/v1/ransomware-intel/groups?limit=50');
    expect(list.status).toBe(200);
    const groups = list.body.groups as Array<{
      name: string;
      sources: string[];
      breachHouseTargets: number | null;
      breachWatchCount: number | null;
      liveClaims: number;
    }>;
    const akira = groups.find((g) => g.name === 'Akira');
    expect(akira).toBeTruthy();
    expect(akira!.sources).toEqual(expect.arrayContaining(['directory', 'breachhouse', 'breach-watch']));
    expect(akira!.breachHouseTargets).toBe(40);
    expect(akira!.breachWatchCount).toBe(2);
    const play = groups.find((g) => g.name.toLowerCase() === 'play');
    expect(play?.sources).toEqual(expect.arrayContaining(['breachhouse', 'breach-watch', 'ransomscope']));

    const online = await getJson('/api/v1/ransomware-intel/groups?status=online');
    expect((online.body.groups as Array<{ slug: string }>).map((g) => g.slug)).toEqual(['clop']);
    const searched = await getJson('/api/v1/ransomware-intel/groups?q=akira');
    expect((searched.body.groups as Array<{ name: string }>)[0]!.name).toBe('Akira');
    const byTargets = await getJson('/api/v1/ransomware-intel/groups?sort=targets');
    expect((byTargets.body.groups as Array<{ name: string }>)[0]!.name).toBe('Play');

    const detail = await getJson('/api/v1/ransomware-intel/groups/akira');
    expect(detail.status).toBe(200);
    const group = detail.body.group as { slug: string; sources: string[] };
    expect(group.slug).toBe('akira');
    expect(group.sources).toEqual(expect.arrayContaining(['directory', 'breachhouse', 'breach-watch']));
    const directory = detail.body.directory as { slug: string; meta: string } | null;
    expect(directory?.slug).toBe('akira');
    expect(directory?.meta).toBe('Akira meta (abridged)');

    const rscDetail = await getJson('/api/v1/ransomware-intel/groups/play-ransom');
    expect(rscDetail.status).toBe(200);
    const missing = await getJson('/api/v1/ransomware-intel/groups/does-not-exist');
    expect(missing.status).toBe(404);
  });

  it('merges countries and industries', async () => {
    const countries = await getJson('/api/v1/ransomware-intel/countries?limit=50');
    expect(countries.status).toBe(200);
    const rows = countries.body.countries as Array<{ code: string; total: number; breachWatch: number }>;
    expect(rows[0]).toMatchObject({ code: 'US', total: 12, breachWatch: 1 });
    expect(rows.find((r) => r.code === 'FR')).toMatchObject({ breachWatch: 1, total: 0 });
    expect(countries.body.breachWatchTotal).toBe(3);

    const industries = await getJson('/api/v1/ransomware-intel/industries?limit=50');
    expect(industries.status).toBe(200);
    const sectors = industries.body.sectors as Array<{ slug: string; victims: number; sharePct: number }>;
    expect(sectors[0]).toMatchObject({ slug: 'it', victims: 100 });
    expect(sectors[0]!.sharePct).toBe(67);
  });

  it('serves TTPs (techniques, detections, CVEs) with filters', async () => {
    const { status, body } = await getJson('/api/v1/ransomware-intel/ttps');
    expect(status).toBe(200);
    const totals = body.totals as Record<string, number>;
    expect(totals.techniques).toBe(1);
    expect(totals.detections).toBe(1);
    expect(totals.cves).toBe(1);
    expect((body.techniques as Array<{ techniqueId: string }>)[0]!.techniqueId).toBe('T1486');
    expect((body.detections as Array<{ ruleType: string }>)[0]!.ruleType).toBe('kql');
    expect((body.cves as Array<{ cveId: string }>)[0]!.cveId).toBe('CVE-2026-0001');

    const filtered = await getJson('/api/v1/ransomware-intel/ttps?rule_type=sigma');
    expect(filtered.body.detectionTotal).toBe(0);
    const group = await getJson('/api/v1/ransomware-intel/ttps?group=play');
    expect(group.body.detectionTotal).toBe(1);
    const miss = await getJson('/api/v1/ransomware-intel/ttps?q=nomatch');
    expect(miss.body.techniqueTotal).toBe(0);
  });

  it('serves IOCs with type facets and filters', async () => {
    const { status, body } = await getJson('/api/v1/ransomware-intel/iocs');
    expect(status).toBe(200);
    expect(body.total).toBe(2);
    const types = body.types as Array<{ type: string; count: number }>;
    expect(types.map((t) => t.type)).toEqual(expect.arrayContaining(['domain', 'sha256']));
    const domain = await getJson('/api/v1/ransomware-intel/iocs?type=domain');
    expect(domain.body.total).toBe(1);
    expect((domain.body.iocs as Array<{ value: string }>)[0]!.value).toBe('evil.example');
    const q = await getJson('/api/v1/ransomware-intel/iocs?q=evil');
    expect(q.body.total).toBe(1);
    const group = await getJson('/api/v1/ransomware-intel/iocs?group=play');
    expect(group.body.total).toBe(1);
  });

  it('unifies the breach ledger and supports source/kind filters', async () => {
    const { status, body } = await getJson('/api/v1/ransomware-intel/breaches?limit=50');
    expect(status).toBe(200);
    expect(body.total).toBe(6); // 3 breach-watch + 1 breachhouse breach + 1 lead + 1 stealer
    const counts = body.counts as Record<string, number>;
    expect(counts.breachWatch).toBe(3);
    expect(counts.breaches).toBe(4);
    expect(counts.leads).toBe(1);
    expect(counts.stealers).toBe(1);

    const kind = await getJson('/api/v1/ransomware-intel/breaches?kind=stealer');
    expect(kind.body.total).toBe(1);
    const source = await getJson('/api/v1/ransomware-intel/breaches?source=breachhouse');
    expect(source.body.total).toBe(3);
    const sev = await getJson('/api/v1/ransomware-intel/breaches?severity=critical');
    expect(sev.body.total).toBe(1);
    const category = await getJson('/api/v1/ransomware-intel/breaches?category=data_breach');
    expect(category.body.total).toBe(1);
  });

  it('lists sources with licence and upstream policy facts', async () => {
    const { status, body } = await getJson('/api/v1/ransomware-intel/sources');
    expect(status).toBe(200);
    const sources = body.sources as Array<{
      id: string;
      license: string | null;
      policy?: Array<{ source: string; status: string }>;
    }>;
    const ids = sources.map((s) => s.id);
    expect(ids).toEqual(
      expect.arrayContaining([
        'ransomware-recent',
        'breach-watch',
        'ransomware-groups',
        'breachhouse',
        'ransomscope',
        'leakscope',
      ])
    );
    const rsc = sources.find((s) => s.id === 'ransomscope')!;
    expect(rsc.license).toBe('TLP:CLEAR');
    expect(rsc.policy?.[0]!.source).toBe('ransomware.live');
    const bh = sources.find((s) => s.id === 'breachhouse')!;
    expect(bh.license).toContain('metadata-only');
  });

  it('returns bounded cross-entity search results and an empty shape for blank q', async () => {
    const blank = await getJson('/api/v1/ransomware-intel/search');
    expect(blank.status).toBe(200);
    expect(blank.body.q).toBe('');
    expect(blank.body.groups).toEqual([]);

    const akira = await getJson('/api/v1/ransomware-intel/search?q=akira');
    expect((akira.body.groups as Array<{ name: string }>).some((g) => g.name === 'Akira')).toBe(true);
    expect((akira.body.counts as Record<string, number>).groups).toBeGreaterThan(0);

    const evil = await getJson('/api/v1/ransomware-intel/search?q=evil');
    expect((evil.body.iocs as Array<{ value: string }>)[0]!.value).toBe('evil.example');

    const acme = await getJson('/api/v1/ransomware-intel/search?q=acme');
    expect((acme.body.counts as Record<string, number>).victims).toBeGreaterThan(0);
    expect((acme.body.counts as Record<string, number>).breaches).toBeGreaterThan(0);
  });

  it('reports manifest cache stats', async () => {
    await getJson('/api/v1/ransomware-intel/');
    const { status, body } = await getJson('/api/v1/ransomware-intel/stats');
    expect(status).toBe(200);
    const cache = body.cache as Record<string, { indexLoaded: boolean }>;
    expect(cache.breachWatch!.indexLoaded).toBe(true);
    expect(cache.ransomwareGroups!.indexLoaded).toBe(true);
    expect(cache.breachHouse!.indexLoaded).toBe(true);
    expect(cache.ransomScope!.indexLoaded).toBe(true);
    expect((body.recent as { victims: number }).victims).toBe(0);
  });

  it('reads the cron-warmed recent payload from the last-good KV slot', async () => {
    const kv = {
      get: async (key: string) => (key === RANSOMWARE_LASTGOOD_KV_KEY ? LIVE_PAYLOAD : null),
    };
    const liveEnv = env({ KV_CACHE: kv });
    const overview = await getJson('/api/v1/ransomware-intel/', liveEnv);
    const live = overview.body.live as { available: boolean; count: number; groups: unknown[] };
    expect(live.available).toBe(true);
    expect(live.count).toBe(2);
    expect((overview.body.recentVictims as unknown[]).length).toBe(2);
    expect((overview.body.counts as Record<string, number>).liveVictims).toBe(2);

    const victims = await getJson('/api/v1/ransomware-intel/victims?source=live', liveEnv);
    expect(victims.body.total).toBe(2);
    expect((victims.body.victims as Array<{ origin: string }>)[0]!.origin).toBe('live');

    const industries = await getJson('/api/v1/ransomware-intel/industries', liveEnv);
    const healthcare = (industries.body.sectors as Array<{ name: string; liveClaims: number }>).find(
      (s) => s.name === 'Healthcare'
    );
    expect(healthcare?.liveClaims).toBe(1);

    const stats = await getJson('/api/v1/ransomware-intel/stats', liveEnv);
    expect((stats.body.recent as { available: boolean; victims: number }).available).toBe(true);
    expect((stats.body.recent as { victims: number }).victims).toBe(2);
  });
});

describe('ransomware-intel live builders', () => {
  it('windows and aggregates the warmed payload deterministically', () => {
    const summary = summarizeLive(LIVE_PAYLOAD, 7, NOW);
    expect(summary.available).toBe(true);
    expect(summary.count).toBe(2);
    expect(summary.groups[0]).toEqual({ group: 'Akira', count: 1 });
    expect(summary.sectors.find((s) => s.sector === 'Healthcare')).toEqual({
      sector: 'Healthcare',
      count: 1,
      pct: 50,
    });
    expect(summary.countries).toEqual([
      { country: 'DE', count: 1 },
      { country: 'US', count: 1 },
    ]);
    expect(summarizeLive(null, 7, NOW).available).toBe(false);
    expect(summarizeLive({ ...LIVE_PAYLOAD, victims: [] }, 7, NOW).available).toBe(false);

    // 1-day window drops the 2-day-old victim.
    const recent = summarizeLive(LIVE_PAYLOAD, 1, NOW);
    expect(recent.count).toBe(1);
    expect(recent.victims[0]!.victim).toBe('Live Health Co');
  });

  it('buildOverview prefers the live payload for groups/sectors and keeps static fallback', () => {
    const overview = buildOverview({
      bw: BW_INDEX as never,
      rg: RG_INDEX as never,
      bh: BH_INDEX as never,
      bhCountries: BH_INDEX.countries,
      rsc: RSC_INDEX as never,
      recent: LIVE_PAYLOAD,
      days: 7,
      nowMs: NOW,
    });
    expect(overview.counts.liveVictims).toBe(2);
    expect(overview.live.available).toBe(true);
    expect(overview.topGroups[0]!.group).toBe('Akira'); // tie-break alphabetical
    expect(overview.topGroups[0]!.slug).toBe('akira'); // enriched from directory
    expect(overview.topGroups[0]!.victimsTotal).toBe(100);
    expect(overview.topGroups.find((g) => g.group === 'Play')?.slug).toBeNull(); // not in directory
    expect(overview.topSectors[0]!.count).toBe(1);
    expect(overview.recentVictims.length).toBe(2);
  });
});
