/** Route tests for the BreachHouse metadata-only mirror. */
import { describe, it, expect, afterEach } from 'vitest';
import { Hono } from 'hono';
import type { Env } from '../../src/env';
import { breachHouseRouter } from '../../src/routes/breachhouse-edge-tools';
import { _resetBreachHouseCacheForTests } from '../../src/lib/breachhouse-manifest';

const row = (id: string, target: string, group: string, country: string, status: string) => ({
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
const INDEX = {
  generatedAt: '2026-12-13T00:00:00.000Z',
  upstream: {
    site: 'https://breach.house',
    robots: 'https://breach.house/robots.txt',
    licence: 'All rights reserved — metadata-only mirror',
    apiAccess: 'Public HTML only',
    disclaimer: 'https://breach.house/disclaimer',
    pages: { home: 'https://breach.house/' },
  },
  counts: { victims: 2, groups: 1, sectors: 1, countries: 1, breaches: 1, leads: 0, stealers: 0 },
  notes: ['No gated content'],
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
const SHARDS: Record<string, unknown> = {
  '/data/breachhouse/victims.json': { victims: INDEX.victims },
  '/data/breachhouse/groups.json': { groups: INDEX.groups },
  '/data/breachhouse/breaches.json': { breaches: INDEX.breaches },
  '/data/breachhouse/leads.json': { leads: INDEX.leads },
  '/data/breachhouse/stealers.json': { stealers: INDEX.stealers },
  '/data/breachhouse/sectors.json': { sectors: INDEX.sectors },
  '/data/breachhouse/countries.json': { countries: INDEX.countries },
};
function env(): Env {
  return {
    ASSETS: {
      fetch: async (req: Request) => {
        const path = new URL(req.url).pathname;
        const data = path === '/data/breachhouse/index.json' ? INDEX : SHARDS[path];
        if (!data) return new Response(null, { status: 404 });
        return new Response(JSON.stringify(data), { headers: { 'content-type': 'application/json' } });
      },
    },
  } as unknown as Env;
}
const app = () => {
  const a = new Hono<{ Bindings: Env }>();
  a.route('/api/v1', breachHouseRouter);
  return a;
};

describe('BreachHouse routes', () => {
  afterEach(() => _resetBreachHouseCacheForTests());

  it('serves the index with licence and API facts', async () => {
    const res = await app().request('/api/v1/breachhouse/', {}, env());
    expect(res.status).toBe(200);
    expect(((await res.json()) as { counts: { victims: number } }).counts.victims).toBe(2);
  });

  it('serves filtered ledgers', async () => {
    const r = await app().request('/api/v1/breachhouse/victims?country=DE', {}, env());
    expect(r.status).toBe(200);
    expect(((await r.json()) as { returned: number }).returned).toBe(1);
    for (const kind of ['breaches', 'leads', 'stealers']) {
      expect((await app().request(`/api/v1/breachhouse/${kind}`, {}, env())).status, kind).toBe(200);
    }
  });

  it('serves groups, sectors, countries and single country', async () => {
    expect((await app().request('/api/v1/breachhouse/groups?q=play', {}, env())).status).toBe(200);
    expect((await app().request('/api/v1/breachhouse/sectors', {}, env())).status).toBe(200);
    const one = await app().request('/api/v1/breachhouse/countries?code=us', {}, env());
    expect(one.status).toBe(200);
    expect(((await one.json()) as { country: { name: string } }).country.name).toBe('United States');
    expect((await app().request('/api/v1/breachhouse/countries?code=nope', {}, env())).status).toBe(404);
  });

  it('serves stats with cache state', async () => {
    const res = await app().request('/api/v1/breachhouse/stats', {}, env());
    expect(res.status).toBe(200);
    expect(((await res.json()) as { cache: { indexLoaded: boolean } }).cache.indexLoaded).toBe(true);
  });
});
