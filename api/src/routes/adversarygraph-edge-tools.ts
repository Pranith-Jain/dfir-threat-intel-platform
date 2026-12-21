/**
 * 1200km / AdversaryGraph / Threat Matrix REST surface — metadata-only mirror.
 *
 *   GET /adversarygraph/                   full index (site, product, counts, research/docs/repos/guides)
 *   GET /adversarygraph/research?q=        selected research cards
 *   GET /adversarygraph/guides?section=&q= guide/article index grouped by section
 *   GET /adversarygraph/capabilities       public vs self-hosted capability lists + links
 *   GET /adversarygraph/stats              counts + cache stats + licence boundary
 *
 * All routes are read-only and sit under the global /api/v1 key gate.
 */
import { Hono } from 'hono';
import type { Env } from '../env';
import {
  adversaryGraphCacheStats,
  filterAdversaryGraphGuides,
  filterAdversaryGraphResearch,
  loadAdversaryGraphIndex,
} from '../lib/adversarygraph-manifest';

export const adversaryGraphRouter = new Hono<{ Bindings: Env }>();

const JSON_HEADERS = { 'cache-control': 'public, max-age=600' } as const;

adversaryGraphRouter.get('/adversarygraph/', async (c) => {
  const idx = await loadAdversaryGraphIndex(c.env.ASSETS);
  if (!idx) return c.json({ error: 'manifest_unavailable' }, 503, { 'cache-control': 'no-store' });
  return c.json(idx, 200, JSON_HEADERS);
});

adversaryGraphRouter.get('/adversarygraph/research', async (c) => {
  const idx = await loadAdversaryGraphIndex(c.env.ASSETS);
  if (!idx) return c.json({ error: 'manifest_unavailable' }, 503, { 'cache-control': 'no-store' });
  const research = filterAdversaryGraphResearch(idx, c.req.query('q'));
  return c.json({ total: idx.research.length, returned: research.length, research }, 200, JSON_HEADERS);
});

adversaryGraphRouter.get('/adversarygraph/guides', async (c) => {
  const idx = await loadAdversaryGraphIndex(c.env.ASSETS);
  if (!idx) return c.json({ error: 'manifest_unavailable' }, 503, { 'cache-control': 'no-store' });
  const guides = filterAdversaryGraphGuides(idx, {
    section: c.req.query('section'),
    q: c.req.query('q'),
  });
  const sections = [...new Set(idx.guides.map((g) => g.section))];
  return c.json({ total: idx.guides.length, returned: guides.length, sections, guides }, 200, JSON_HEADERS);
});

adversaryGraphRouter.get('/adversarygraph/capabilities', async (c) => {
  const idx = await loadAdversaryGraphIndex(c.env.ASSETS);
  if (!idx) return c.json({ error: 'manifest_unavailable' }, 503, { 'cache-control': 'no-store' });
  return c.json(
    {
      adversarygraph: idx.adversarygraph,
      threatMatrix: idx.threatMatrix,
      upstream: idx.upstream,
    },
    200,
    JSON_HEADERS
  );
});

adversaryGraphRouter.get('/adversarygraph/stats', async (c) => {
  const idx = await loadAdversaryGraphIndex(c.env.ASSETS);
  if (!idx) return c.json({ error: 'manifest_unavailable' }, 503, { 'cache-control': 'no-store' });
  return c.json(
    {
      counts: idx.counts,
      latestRelease: idx.adversarygraph.latestRelease,
      generatedAt: idx.generatedAt,
      licenceBoundary: idx.upstream.siteLicense,
      cache: adversaryGraphCacheStats(),
    },
    200,
    JSON_HEADERS
  );
});
