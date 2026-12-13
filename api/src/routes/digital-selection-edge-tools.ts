/** Digital Selection REST surface (CC BY 4.0 mirror of digitalselection.io).
 *
 *  All routes are read-only and served from the static mirror in
 *  public/data/digital-selection/ through env.ASSETS:
 *    /digital-selection/             index summary + counts + facets
 *    /digital-selection/entries      slim rows, all facets filterable
 *    /digital-selection/entries/:id  full body (bucket-resolved)
 *    /digital-selection/workflows    workflow list from the index
 *    /digital-selection/workflows/:id  full workflow body
 *    /digital-selection/facets       facet value lists + counts
 *    /digital-selection/catalogs     credited upstream tool catalogs
 *    /digital-selection/ethics       ethics / legal / licensing prose
 *    /digital-selection/about        about / methodology prose
 *    /digital-selection/stats        counts + cache state
 */
import { Hono } from 'hono';
import type { Env } from '../env';
import {
  countDigitalSelectionEntries,
  digitalSelectionCacheStats,
  filterDigitalSelectionEntries,
  getDigitalSelectionEntry,
  loadDigitalSelectionEntries,
  loadDigitalSelectionIndex,
  loadDigitalSelectionWorkflow,
  type DsFilterOptions,
} from '../lib/digital-selection-manifest';

export const digitalSelectionRouter = new Hono<{ Bindings: Env }>();

const JSON_HEADERS = { 'cache-control': 'public, max-age=600' } as const;

function clampInt(raw: string | undefined, fallback: number, max: number): number {
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return fallback;
  return Math.min(Math.floor(n), max);
}

function filterOptions(c: { req: { query: (k: string) => string | undefined } }): DsFilterOptions {
  const rawOffset = Number(c.req.query('offset'));
  return {
    q: c.req.query('q'),
    section: c.req.query('section'),
    category: c.req.query('category'),
    subcategory: c.req.query('subcategory'),
    platform: c.req.query('platform'),
    costGroup: c.req.query('costGroup'),
    cost: c.req.query('cost'),
    country: c.req.query('country'),
    state: c.req.query('state'),
    limit: clampInt(c.req.query('limit'), 100, 500),
    offset: Number.isFinite(rawOffset) ? Math.max(0, Math.floor(rawOffset)) : 0,
  };
}

digitalSelectionRouter.get('/digital-selection/', async (c) => {
  const idx = await loadDigitalSelectionIndex(c.env.ASSETS);
  return c.json(
    {
      source: idx.source,
      sourceUrl: idx.sourceUrl,
      license: idx.license,
      curator: idx.curator,
      repo: idx.repo,
      upstreamUpdated: idx.upstreamUpdated,
      generatedAt: idx.generatedAt,
      counts: idx.counts,
      modes: idx.modes,
      facets: idx.facets,
      // The SPA drives its Workflows / Ethics / About tabs from this one
      // fetch, so the index summary carries them too (156 KB mirror file).
      workflows: idx.workflows,
      catalogs: idx.catalogs,
      ethics: idx.ethics,
      about: idx.about,
      buckets: idx.buckets,
      catalogCount: idx.catalogs.length,
      workflowCount: idx.workflows.length,
    },
    200,
    JSON_HEADERS
  );
});

digitalSelectionRouter.get('/digital-selection/entries', async (c) => {
  const { entries } = await loadDigitalSelectionEntries(c.env.ASSETS);
  const opts = filterOptions(c);
  const filtered = filterDigitalSelectionEntries(entries, opts);
  return c.json(
    {
      count: filtered.length,
      total: countDigitalSelectionEntries(entries, opts),
      entries: filtered,
    },
    200,
    JSON_HEADERS
  );
});

digitalSelectionRouter.get('/digital-selection/entries/:id', async (c) => {
  const entry = await getDigitalSelectionEntry(c.env.ASSETS, c.req.param('id'));
  if (!entry) return c.json({ error: 'entry_not_found' }, 404, JSON_HEADERS);
  return c.json(entry, 200, JSON_HEADERS);
});

digitalSelectionRouter.get('/digital-selection/workflows', async (c) => {
  const idx = await loadDigitalSelectionIndex(c.env.ASSETS);
  return c.json({ count: idx.workflows.length, workflows: idx.workflows }, 200, JSON_HEADERS);
});

digitalSelectionRouter.get('/digital-selection/workflows/:id', async (c) => {
  const wf = await loadDigitalSelectionWorkflow(c.env.ASSETS, c.req.param('id'));
  if (!wf) return c.json({ error: 'workflow_not_found' }, 404, JSON_HEADERS);
  return c.json(wf, 200, JSON_HEADERS);
});

digitalSelectionRouter.get('/digital-selection/facets', async (c) => {
  const idx = await loadDigitalSelectionIndex(c.env.ASSETS);
  return c.json(idx.facets, 200, JSON_HEADERS);
});

digitalSelectionRouter.get('/digital-selection/catalogs', async (c) => {
  const idx = await loadDigitalSelectionIndex(c.env.ASSETS);
  return c.json({ count: idx.catalogs.length, catalogs: idx.catalogs }, 200, JSON_HEADERS);
});

digitalSelectionRouter.get('/digital-selection/ethics', async (c) => {
  const idx = await loadDigitalSelectionIndex(c.env.ASSETS);
  return c.json(idx.ethics, 200, JSON_HEADERS);
});

digitalSelectionRouter.get('/digital-selection/about', async (c) => {
  const idx = await loadDigitalSelectionIndex(c.env.ASSETS);
  return c.json(idx.about, 200, JSON_HEADERS);
});

digitalSelectionRouter.get('/digital-selection/stats', async (c) => {
  const idx = await loadDigitalSelectionIndex(c.env.ASSETS);
  return c.json(
    {
      source: idx.source,
      license: idx.license,
      counts: idx.counts,
      generatedAt: idx.generatedAt,
      cache: digitalSelectionCacheStats(),
    },
    200,
    JSON_HEADERS
  );
});
