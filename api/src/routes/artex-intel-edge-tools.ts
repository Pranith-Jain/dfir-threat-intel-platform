/**
 * ARTEX Intel REST surface — MIT-licensed IOC lookup from
 * intel-sauron-ai/artex_intel (Sauron AI job research output).
 *
 *   GET /artex-intel/                index: stats, coverage, reports, source register
 *   GET /artex-intel/iocs            filters: q, type, priority, source, attack, limit, offset
 *   GET /artex-intel/lookup?value=   exact indicator match (lead, not a verdict)
 *   GET /artex-intel/sources         source register with report links
 *   GET /artex-intel/stats           corpus + cache stats
 *
 * All routes are read-only and sit under the global /api/v1 key gate.
 */
import { Hono } from 'hono';
import type { Env } from '../env';
import {
  artexIntelCacheStats,
  filterArtexIntelIocs,
  loadArtexIntelIndex,
  loadArtexIntelIocs,
  lookupArtexIntelIndicator,
} from '../lib/artex-intel-manifest';

export const artexIntelRouter = new Hono<{ Bindings: Env }>();

const JSON_HEADERS = { 'cache-control': 'public, max-age=600' } as const;

function clampLimit(raw: string | undefined, fallback: number, max: number): number {
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return fallback;
  return Math.min(Math.floor(n), max);
}

artexIntelRouter.get('/artex-intel/', async (c) => {
  const idx = await loadArtexIntelIndex(c.env.ASSETS);
  if (!idx) return c.json({ error: 'manifest_unavailable' }, 503, { 'cache-control': 'no-store' });
  return c.json(idx, 200, JSON_HEADERS);
});

artexIntelRouter.get('/artex-intel/iocs', async (c) => {
  const rows = await loadArtexIntelIocs(c.env.ASSETS);
  const offset = Math.max(0, Math.floor(Number(c.req.query('offset') || 0) || 0));
  const iocs = filterArtexIntelIocs(rows, {
    q: c.req.query('q'),
    type: c.req.query('type'),
    priority: c.req.query('priority'),
    source: c.req.query('source'),
    attack: c.req.query('attack'),
    limit: clampLimit(c.req.query('limit'), 100, 2000),
    offset,
  });
  return c.json({ total: rows.length, returned: iocs.length, offset, iocs }, 200, JSON_HEADERS);
});

artexIntelRouter.get('/artex-intel/lookup', async (c) => {
  const value = c.req.query('value');
  if (!value) return c.json({ error: 'missing_value' }, 400, { 'cache-control': 'no-store' });
  const rows = await loadArtexIntelIocs(c.env.ASSETS);
  const matches = lookupArtexIntelIndicator(rows, value);
  const idx = await loadArtexIntelIndex(c.env.ASSETS);
  return c.json(
    {
      value,
      match: matches.length > 0,
      count: matches.length,
      caveat:
        idx?.upstream.caveat ??
        'A match is a lead for investigation, not a blocklist verdict.',
      matches,
    },
    200,
    JSON_HEADERS
  );
});

artexIntelRouter.get('/artex-intel/sources', async (c) => {
  const idx = await loadArtexIntelIndex(c.env.ASSETS);
  if (!idx) return c.json({ error: 'manifest_unavailable' }, 503, { 'cache-control': 'no-store' });
  const reports = idx.reports ?? {};
  const sources = idx.sources.map((s) => ({
    ...s,
    reportUrl: reports[s.id] ?? null,
  }));
  return c.json({ count: sources.length, sources }, 200, JSON_HEADERS);
});

artexIntelRouter.get('/artex-intel/stats', async (c) => {
  const idx = await loadArtexIntelIndex(c.env.ASSETS);
  if (!idx) return c.json({ error: 'manifest_unavailable' }, 503, { 'cache-control': 'no-store' });
  return c.json(
    {
      stats: idx.stats,
      coverage: idx.coverage,
      upstream: {
        repo: idx.upstream.repo,
        license: idx.upstream.license,
        refresh: idx.upstream.refresh,
      },
      cache: artexIntelCacheStats(),
    },
    200,
    JSON_HEADERS
  );
});
