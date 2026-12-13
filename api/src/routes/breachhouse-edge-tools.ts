/**
 * BreachHouse REST surface — metadata-only mirror of public breach.house
 * listing pages (no API calls, no gated content, no upstream prose).
 *
 *   GET /breachhouse/            slim index, counts, licence facts
 *   GET /breachhouse/victims     q/group/country/sector/leakStatus/limit/offset
 *   GET /breachhouse/groups      q/limit
 *   GET /breachhouse/breaches    same ledger filters as /victims
 *   GET /breachhouse/leads       same ledger filters
 *   GET /breachhouse/stealers    same ledger filters
 *   GET /breachhouse/sectors     q/limit
 *   GET /breachhouse/countries   q/limit (?code= for one)
 *   GET /breachhouse/stats       cache + corpus stats
 *
 * Read-only, served from env.ASSETS. Key-gated by the global /api/v1/*
 * middleware in api/src/index.ts.
 */
import { Hono } from 'hono';
import type { Env } from '../env';
import { logError } from '../lib/logger';
import { internalError } from '../lib/api-error';
import {
  filterBhRows,
  getBhCountry,
  loadBhBreaches,
  loadBhCountries,
  loadBhGroups,
  loadBhLeads,
  loadBhSectors,
  loadBhStealers,
  loadBhVictims,
  loadBreachHouseIndex,
  breachHouseCacheStats,
  type BhListOptions,
} from '../lib/breachhouse-manifest';

export const breachHouseRouter = new Hono<{ Bindings: Env }>();

const JSON_HEADERS = { 'cache-control': 'public, max-age=600' } as const;
const clamp = (raw: string | undefined, fallback: number, max: number): number => {
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return fallback;
  return Math.min(Math.floor(n), max);
};
const opts = (c: { req: { query: (k: string) => string | undefined } }): BhListOptions => ({
  q: c.req.query('q'),
  group: c.req.query('group'),
  country: c.req.query('country'),
  sector: c.req.query('sector'),
  leakStatus: c.req.query('leakStatus'),
  limit: clamp(c.req.query('limit'), 100, 500),
  offset: clamp(c.req.query('offset'), 0, 100000),
});

breachHouseRouter.get('/breachhouse/', async (c) => {
  try {
    const idx = await loadBreachHouseIndex(c.env.ASSETS);
    return c.json(
      {
        generatedAt: idx.generatedAt,
        upstream: idx.upstream,
        counts: idx.counts,
        notes: idx.notes,
        groups: idx.groups,
        sectors: idx.sectors,
        countries: idx.countries.slice(0, 30),
        samples: { victims: idx.victims, breaches: idx.breaches, leads: idx.leads, stealers: idx.stealers },
      },
      200,
      JSON_HEADERS
    );
  } catch (e) {
    logError('breachhouse index failed', e);
    return internalError(c, `breachhouse_index_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});

breachHouseRouter.get('/breachhouse/victims', async (c) => {
  try {
    const rows = filterBhRows(await loadBhVictims(c.env.ASSETS), opts(c));
    return c.json({ returned: rows.length, victims: rows }, 200, JSON_HEADERS);
  } catch (e) {
    logError('breachhouse victims failed', e);
    return internalError(c, `breachhouse_victims_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});

breachHouseRouter.get('/breachhouse/groups', async (c) => {
  try {
    const groups = await loadBhGroups(c.env.ASSETS);
    const rows = filterBhRows(groups, { q: c.req.query('q'), limit: clamp(c.req.query('limit'), 100, 500) }, [
      'name',
      'slug',
    ]);
    return c.json({ count: groups.length, returned: rows.length, groups: rows }, 200, JSON_HEADERS);
  } catch (e) {
    logError('breachhouse groups failed', e);
    return internalError(c, `breachhouse_groups_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});

for (const kind of ['breaches', 'leads', 'stealers'] as const) {
  breachHouseRouter.get(`/breachhouse/${kind}`, async (c) => {
    try {
      const rows =
        kind === 'breaches'
          ? await loadBhBreaches(c.env.ASSETS)
          : kind === 'leads'
            ? await loadBhLeads(c.env.ASSETS)
            : await loadBhStealers(c.env.ASSETS);
      const filtered = filterBhRows(rows, opts(c));
      return c.json({ returned: filtered.length, [kind]: filtered }, 200, JSON_HEADERS);
    } catch (e) {
      logError(`breachhouse ${kind} failed`, e);
      return internalError(c, `breachhouse_${kind}_failed: ${e instanceof Error ? e.message : String(e)}`);
    }
  });
}

breachHouseRouter.get('/breachhouse/sectors', async (c) => {
  try {
    const rows = filterBhRows(
      await loadBhSectors(c.env.ASSETS),
      {
        q: c.req.query('q'),
        limit: clamp(c.req.query('limit'), 100, 500),
      },
      ['name', 'slug']
    );
    return c.json({ returned: rows.length, sectors: rows }, 200, JSON_HEADERS);
  } catch (e) {
    logError('breachhouse sectors failed', e);
    return internalError(c, `breachhouse_sectors_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});

breachHouseRouter.get('/breachhouse/countries', async (c) => {
  try {
    const countries = await loadBhCountries(c.env.ASSETS);
    const code = c.req.query('code');
    if (code) {
      const one = getBhCountry(countries, code);
      return c.json({ country: one }, one ? 200 : 404, JSON_HEADERS);
    }
    const rows = filterBhRows(
      countries,
      {
        q: c.req.query('q'),
        limit: clamp(c.req.query('limit'), 300, 500),
      },
      ['code', 'name']
    );
    return c.json({ count: countries.length, returned: rows.length, countries: rows }, 200, JSON_HEADERS);
  } catch (e) {
    logError('breachhouse countries failed', e);
    return internalError(c, `breachhouse_countries_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});

breachHouseRouter.get('/breachhouse/stats', async (c) => {
  try {
    const idx = await loadBreachHouseIndex(c.env.ASSETS);
    return c.json(
      {
        counts: idx.counts,
        licence: idx.upstream.licence,
        apiAccess: idx.upstream.apiAccess,
        cache: breachHouseCacheStats(),
      },
      200,
      JSON_HEADERS
    );
  } catch (e) {
    logError('breachhouse stats failed', e);
    return internalError(c, `breachhouse_stats_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});
