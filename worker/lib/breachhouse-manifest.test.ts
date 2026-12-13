import { describe, it, expect, beforeEach } from 'vitest';
import {
  loadBreachHouseIndex,
  loadBhVictims,
  loadBhGroups,
  loadBhBreaches,
  loadBhLeads,
  loadBhStealers,
  loadBhSectors,
  loadBhCountries,
  filterBhRows,
  getBhCountry,
  getBhSector,
  breachHouseCacheStats,
  _resetBreachHouseCacheForTests,
  type BreachHouseIndex,
  type BhLedgerRow,
} from './breachhouse-manifest';

function mockAssets(files: Record<string, unknown>): Fetcher {
  return {
    fetch: async (req: Request) => {
      const data = files[new URL(req.url).pathname];
      if (data === undefined) return new Response(null, { status: 404 });
      return new Response(JSON.stringify(data), { headers: { 'content-type': 'application/json' } });
    },
  } as unknown as Fetcher;
}

const row = (id: string, target: string, group: string, country: string, status: string): BhLedgerRow => ({
  id,
  target,
  group,
  country,
  sector: 'IT',
  sectorSlug: 'it',
  leakStatus: status,
  discovered: '2026-12-13',
  url: `https://breach.house/ransomware-victim/${id}`,
});
const INDEX: BreachHouseIndex = {
  generatedAt: '2026-12-13T00:00:00Z',
  upstream: {
    site: 'https://breach.house',
    robots: 'https://breach.house/robots.txt',
    licence: 'All rights reserved — metadata-only mirror',
    apiAccess: 'Public HTML only',
    disclaimer: 'https://breach.house/disclaimer',
    pages: { home: 'https://breach.house/' },
  },
  counts: { victims: 2, groups: 1, sectors: 1, countries: 1, breaches: 1, leads: 1, stealers: 1 },
  notes: ['No upstream prose or gated content'],
  victims: [row('a', 'acme.com', 'Play', 'US', 'leaked'), row('b', 'beta.io', 'LockBit', 'DE', 'pending')],
  groups: [{ slug: 'play', name: 'Play', targets: 159, recent: '2026-12-13', url: 'https://breach.house/groups/play' }],
  sectors: [{ slug: 'it', name: 'IT', victims: 100, url: 'https://breach.house/category/it' }],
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
  ],
  breaches: [row('c', 'db.zip', 'NEW MIX', 'CL', 'leaked')],
  leads: [],
  stealers: [],
};

const ASSETS = mockAssets({
  '/data/breachhouse/index.json': INDEX,
  '/data/breachhouse/victims.json': { victims: INDEX.victims },
  '/data/breachhouse/groups.json': { groups: INDEX.groups },
  '/data/breachhouse/breaches.json': { breaches: INDEX.breaches },
  '/data/breachhouse/leads.json': { leads: INDEX.leads },
  '/data/breachhouse/stealers.json': { stealers: INDEX.stealers },
  '/data/breachhouse/sectors.json': { sectors: INDEX.sectors },
  '/data/breachhouse/countries.json': { countries: INDEX.countries },
});

describe('breachhouse manifest', () => {
  beforeEach(() => _resetBreachHouseCacheForTests());

  it('loads and caches the slim index', async () => {
    expect(await loadBreachHouseIndex(ASSETS)).toEqual(INDEX);
    expect(await loadBreachHouseIndex(ASSETS)).toEqual(INDEX);
    expect(breachHouseCacheStats().indexLoaded).toBe(true);
  });

  it('reports the build script when the index is missing', async () => {
    await expect(loadBreachHouseIndex(mockAssets({}))).rejects.toThrow(/build-breachhouse-manifest\.mjs/);
  });

  it('loads all shards with LRU caching', async () => {
    expect(await loadBhVictims(ASSETS)).toHaveLength(2);
    expect(await loadBhGroups(ASSETS)).toHaveLength(1);
    expect(await loadBhBreaches(ASSETS)).toHaveLength(1);
    expect(await loadBhLeads(ASSETS)).toHaveLength(0);
    expect(await loadBhStealers(ASSETS)).toHaveLength(0);
    expect(await loadBhSectors(ASSETS)).toHaveLength(1);
    expect(await loadBhCountries(ASSETS)).toHaveLength(1);
    await loadBhVictims(ASSETS);
    expect(breachHouseCacheStats().hits).toBeGreaterThan(0);
    expect(breachHouseCacheStats().shards).toBe(7);
  });

  it('filters ledger rows', async () => {
    const victims = await loadBhVictims(ASSETS);
    expect(filterBhRows(victims, { q: 'acme' })).toHaveLength(1);
    expect(filterBhRows(victims, { country: 'DE' })).toHaveLength(1);
    expect(filterBhRows(victims, { leakStatus: 'leaked' })).toHaveLength(1);
    expect(filterBhRows(victims, { group: 'lockbit' })).toHaveLength(1);
    expect(filterBhRows(victims, { limit: 1 })).toHaveLength(1);
  });

  it('looks up countries and sectors', async () => {
    expect(getBhCountry(await loadBhCountries(ASSETS), 'us')?.name).toBe('United States');
    expect(getBhCountry(await loadBhCountries(ASSETS), 'nope')).toBeNull();
    expect(getBhSector(INDEX.sectors, 'IT')?.name).toBe('IT');
  });

  it('resets all caches', async () => {
    await loadBreachHouseIndex(ASSETS);
    await loadBhVictims(ASSETS);
    _resetBreachHouseCacheForTests();
    expect(breachHouseCacheStats()).toMatchObject({ indexLoaded: false, shards: 0, hits: 0, misses: 0 });
  });
});
