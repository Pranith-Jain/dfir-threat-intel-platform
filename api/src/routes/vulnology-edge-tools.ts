/** Vulnology REST surface — metadata-only mirror of a Lean 4 formalisation of
 *  CWE weaknesses plus the login-gated ChainReactors Cyber platform.
 *
 *  GET /vulnology/                        index, counts, views, licence facts
 *  GET /vulnology/weaknesses              filters: q, abstraction, status, formalized, limit
 *  GET /vulnology/weaknesses/:id          full per-CWE metadata body
 *  GET /vulnology/views                   filters: q, limit
 *  GET /vulnology/proofs                  parent-classification theorems + boundaries
 *  GET /vulnology/stats                   cache + corpus stats
 */
import { Hono } from 'hono';
import type { Env } from '../env';
import {
  filterVulnologyProofs,
  filterVulnologyViews,
  filterVulnologyWeaknesses,
  getVulnologyWeakness,
  loadVulnologyIndex,
  loadVulnologyProofs,
  vulnologyCacheStats,
} from '../lib/vulnology-manifest';

export const vulnologyRouter = new Hono<{ Bindings: Env }>();

const JSON_HEADERS = { 'cache-control': 'public, max-age=600' } as const;

function clampLimit(raw: string | undefined, fallback: number, max: number): number {
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return fallback;
  return Math.min(Math.floor(n), max);
}

vulnologyRouter.get('/vulnology/', async (c) => {
  const idx = await loadVulnologyIndex(c.env.ASSETS);
  return c.json(
    {
      generatedAt: idx.generatedAt,
      upstream: idx.upstream,
      counts: idx.counts,
      documented: idx.documented,
      notes: idx.notes,
      views: idx.views,
      weaknessSample: idx.weaknessIndex.slice(0, 24),
    },
    200,
    JSON_HEADERS
  );
});

vulnologyRouter.get('/vulnology/weaknesses', async (c) => {
  const idx = await loadVulnologyIndex(c.env.ASSETS);
  const formalizedRaw = c.req.query('formalized');
  const weaknesses = filterVulnologyWeaknesses(idx, {
    q: c.req.query('q'),
    abstraction: c.req.query('abstraction'),
    status: c.req.query('status'),
    formalized: formalizedRaw === undefined ? undefined : formalizedRaw === 'true',
    limit: clampLimit(c.req.query('limit'), 100, 500),
  });
  return c.json({ count: weaknesses.length, weaknesses }, 200, JSON_HEADERS);
});

vulnologyRouter.get('/vulnology/weaknesses/:id', async (c) => {
  const body = await getVulnologyWeakness(c.env.ASSETS, c.req.param('id'));
  if (!body) return c.json({ error: 'not_found' }, 404, { 'cache-control': 'no-store' });
  return c.json(body, 200, JSON_HEADERS);
});

vulnologyRouter.get('/vulnology/views', async (c) => {
  const idx = await loadVulnologyIndex(c.env.ASSETS);
  const views = filterVulnologyViews(idx, { q: c.req.query('q'), limit: clampLimit(c.req.query('limit'), 100, 500) });
  return c.json({ count: views.length, views }, 200, JSON_HEADERS);
});

vulnologyRouter.get('/vulnology/proofs', async (c) => {
  const file = await loadVulnologyProofs(c.env.ASSETS);
  if (!file) return c.json({ error: 'proofs_unavailable' }, 503, { 'cache-control': 'no-store' });
  const viewRaw = c.req.query('view');
  const proofs = filterVulnologyProofs(file, {
    child: c.req.query('child'),
    parent: c.req.query('parent'),
    view: viewRaw === undefined ? undefined : Number(viewRaw),
    limit: clampLimit(c.req.query('limit'), 100, 500),
  });
  return c.json({ count: file.count, returned: proofs.length, proofs }, 200, JSON_HEADERS);
});

vulnologyRouter.get('/vulnology/stats', async (c) => {
  const idx = await loadVulnologyIndex(c.env.ASSETS);
  return c.json(
    {
      counts: idx.counts,
      catalogVersion: idx.upstream.catalogVersion,
      catalogueDate: idx.upstream.catalogDate,
      cache: vulnologyCacheStats(),
      licence: idx.upstream.licence,
    },
    200,
    JSON_HEADERS
  );
});
