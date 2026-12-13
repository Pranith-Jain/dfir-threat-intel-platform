/**
 * RansomScope REST surface — redistributable TLP:CLEAR slice of the
 * ransomscope.com STIX 2.1 / RSS mirror.
 *
 *   GET /ransomscope/             slim index, counts, licence/source policy
 *   GET /ransomscope/groups       filter q/limit (all 14 STIX actor objects)
 *   GET /ransomscope/victims     filter q/group/limit
 *   GET /ransomscope/iocs        filter q/type/group/limit/offset
 *   GET /ransomscope/cves        filter q/vendor/limit/offset
 *   GET /ransomscope/detections  filter q/ruleType/group/limit/offset
 *   GET /ransomscope/techniques  filter q/tactic/limit
 *   GET /ransomscope/changelog   filter q/category/limit
 *   GET /ransomscope/stats       cache + corpus stats
 *
 * Read-only, served from env.ASSETS. Key-gated by the global /api/v1/*
 * middleware in api/src/index.ts.
 */
import { Hono } from 'hono';
import type { Env } from '../env';
import { logError } from '../lib/logger';
import { internalError } from '../lib/api-error';
import {
  filterRscRows,
  getRscGroup,
  loadRansomScopeIndex,
  loadRscChangelog,
  loadRscCves,
  loadRscDetections,
  loadRscGroups,
  loadRscIocs,
  loadRscTechniques,
  loadRscVictims,
  ransomScopeCacheStats,
  type RscListOptions,
} from '../lib/ransomscope-manifest';

export const ransomScopeRouter = new Hono<{ Bindings: Env }>();

const JSON_HEADERS = { 'cache-control': 'public, max-age=600' } as const;
const clamp = (raw: string | undefined, fallback: number, max: number): number => {
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return fallback;
  return Math.min(Math.floor(n), max);
};
const opts = (c: { req: { query: (k: string) => string | undefined } }, max = 500): RscListOptions => ({
  q: c.req.query('q'),
  type: c.req.query('type'),
  group: c.req.query('group'),
  ruleType: c.req.query('ruleType'),
  limit: clamp(c.req.query('limit'), 100, max),
  offset: clamp(c.req.query('offset'), 0, 100000),
});

ransomScopeRouter.get('/ransomscope/', async (c) => {
  try {
    const idx = await loadRansomScopeIndex(c.env.ASSETS);
    return c.json(
      {
        generatedAt: idx.generatedAt,
        upstream: idx.upstream,
        counts: idx.counts,
        groups: idx.groups,
        techniqueIndex: idx.techniqueIndex,
        samples: { cves: idx.cveSample, iocs: idx.iocSample, detections: idx.detectionSample },
        changelog: idx.changelog,
        notes: idx.notes,
      },
      200,
      JSON_HEADERS
    );
  } catch (e) {
    logError('ransomscope index failed', e);
    return internalError(c, `ransomscope_index_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});

ransomScopeRouter.get('/ransomscope/groups', async (c) => {
  try {
    const groups = await loadRscGroups(c.env.ASSETS);
    const slug = c.req.query('slug');
    if (slug) {
      const one = getRscGroup(groups, slug);
      return c.json({ group: one }, one ? 200 : 404, JSON_HEADERS);
    }
    const rows = filterRscRows(groups, opts(c), ['name', 'slug', 'aliases', 'description']);
    return c.json({ count: groups.length, returned: rows.length, groups: rows }, 200, JSON_HEADERS);
  } catch (e) {
    logError('ransomscope groups failed', e);
    return internalError(c, `ransomscope_groups_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});

ransomScopeRouter.get('/ransomscope/victims', async (c) => {
  try {
    const rows = filterRscRows(await loadRscVictims(c.env.ASSETS), opts(c), ['name', 'groupName', 'description']);
    return c.json({ returned: rows.length, victims: rows }, 200, JSON_HEADERS);
  } catch (e) {
    logError('ransomscope victims failed', e);
    return internalError(c, `ransomscope_victims_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});

ransomScopeRouter.get('/ransomscope/iocs', async (c) => {
  try {
    const rows = filterRscRows(await loadRscIocs(c.env.ASSETS), opts(c), ['type', 'value', 'groupName']);
    return c.json({ returned: rows.length, iocs: rows }, 200, JSON_HEADERS);
  } catch (e) {
    logError('ransomscope iocs failed', e);
    return internalError(c, `ransomscope_iocs_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});

ransomScopeRouter.get('/ransomscope/cves', async (c) => {
  try {
    const rows = filterRscRows(await loadRscCves(c.env.ASSETS), opts(c), ['cveId', 'vendor', 'product', 'description']);
    return c.json({ returned: rows.length, cves: rows }, 200, JSON_HEADERS);
  } catch (e) {
    logError('ransomscope cves failed', e);
    return internalError(c, `ransomscope_cves_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});

ransomScopeRouter.get('/ransomscope/detections', async (c) => {
  try {
    const rows = filterRscRows(await loadRscDetections(c.env.ASSETS), opts(c), ['name', 'ruleType', 'groupName']);
    return c.json({ returned: rows.length, detections: rows }, 200, JSON_HEADERS);
  } catch (e) {
    logError('ransomscope detections failed', e);
    return internalError(c, `ransomscope_detections_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});

ransomScopeRouter.get('/ransomscope/techniques', async (c) => {
  try {
    const rows = filterRscRows(await loadRscTechniques(c.env.ASSETS), opts(c), [
      'techniqueId',
      'name',
      'tactic',
      'usedBy',
    ]);
    return c.json({ returned: rows.length, techniques: rows }, 200, JSON_HEADERS);
  } catch (e) {
    logError('ransomscope techniques failed', e);
    return internalError(c, `ransomscope_techniques_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});

ransomScopeRouter.get('/ransomscope/changelog', async (c) => {
  try {
    const rows = filterRscRows(await loadRscChangelog(c.env.ASSETS), opts(c, 200), [
      'category',
      'title',
      'summary',
      'published',
    ]);
    return c.json({ returned: rows.length, changelog: rows }, 200, JSON_HEADERS);
  } catch (e) {
    logError('ransomscope changelog failed', e);
    return internalError(c, `ransomscope_changelog_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});

ransomScopeRouter.get('/ransomscope/stats', async (c) => {
  try {
    const idx = await loadRansomScopeIndex(c.env.ASSETS);
    return c.json(
      {
        counts: idx.counts,
        licence: idx.upstream.licence,
        sourcePolicy: idx.upstream.sourcePolicy,
        cache: ransomScopeCacheStats(),
      },
      200,
      JSON_HEADERS
    );
  } catch (e) {
    logError('ransomscope stats failed', e);
    return internalError(c, `ransomscope_stats_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});
