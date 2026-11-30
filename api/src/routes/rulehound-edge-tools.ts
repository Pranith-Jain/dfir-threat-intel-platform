/**
 * Rulehound detection-rule catalog — REST surface.
 *
 * Mirrors the public Google Sheet "Rulehound MITRE ATT&CK Detection Rules
 * Catalog" (see scripts/build-rulehound.mjs). The full slim index is a static
 * asset at /data/rulehound/index.json which the SPA reads directly; these
 * key-gated routes expose filtered slices for API/MCP consumers so a query
 * never has to ship all ~12k rules over the wire.
 *
 * Endpoints (all under /api/v1/rulehound/):
 *   GET  /rulehound/            — slim summary (counts, tabs, rule sources)
 *   GET  /rulehound/tabs        — per-tactic tab summaries
 *   GET  /rulehound/stats       — counts + edge cache stats
 *   GET  /rulehound/rules       — filtered rules (q/source/severity/tactic/technique/platform, limit/offset)
 *   GET  /rulehound/rule/:id    — one rule by Rule ID
 */
import { Hono } from 'hono';
import type { Env } from '../env';
import { logError } from '../lib/logger';
import { internalError, notFound } from '../lib/api-error';
import {
  loadRulehoundIndex,
  filterRulehoundRules,
  getRulehoundRule,
  rulehoundCacheStats,
  type RulehoundFilterOptions,
} from '../lib/rulehound-manifest';

export const rulehoundRouter = new Hono<{ Bindings: Env }>();

function intParam(value: string | undefined): number | undefined {
  if (!value) return undefined;
  const n = Number.parseInt(value, 10);
  return Number.isFinite(n) ? n : undefined;
}

function filters(c: { req: { query: (name: string) => string | undefined } }): RulehoundFilterOptions {
  return {
    q: c.req.query('q') || undefined,
    source: c.req.query('source') || undefined,
    severity: c.req.query('severity') || undefined,
    tactic: c.req.query('tactic') || undefined,
    technique: c.req.query('technique') || undefined,
    platform: c.req.query('platform') || undefined,
    limit: intParam(c.req.query('limit')),
    offset: intParam(c.req.query('offset')),
  };
}

rulehoundRouter.get('/rulehound/', async (c) => {
  try {
    const idx = await loadRulehoundIndex(c.env.ASSETS);
    return c.json({
      source: idx.source,
      sourceUrl: idx.sourceUrl,
      license: idx.license,
      builtAt: idx.builtAt,
      syncedAt: idx.syncedAt,
      counts: idx.counts,
      tabs: idx.tabs,
      ruleSources: idx.ruleSources,
    });
  } catch (e) {
    logError('rulehound index failed', e);
    return internalError(c, `rulehound_index_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});

rulehoundRouter.get('/rulehound/tabs', async (c) => {
  try {
    const idx = await loadRulehoundIndex(c.env.ASSETS);
    return c.json({ total: idx.tabs.length, tabs: idx.tabs });
  } catch (e) {
    logError('rulehound tabs failed', e);
    return internalError(c, `rulehound_tabs_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});

rulehoundRouter.get('/rulehound/stats', async (c) => {
  try {
    const idx = await loadRulehoundIndex(c.env.ASSETS);
    return c.json({ counts: idx.counts, syncedAt: idx.syncedAt, cache: rulehoundCacheStats() });
  } catch (e) {
    logError('rulehound stats failed', e);
    return internalError(c, `rulehound_stats_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});

rulehoundRouter.get('/rulehound/rules', async (c) => {
  try {
    const idx = await loadRulehoundIndex(c.env.ASSETS);
    const result = filterRulehoundRules(idx, filters(c));
    return c.json({ ...result, source: idx.source, syncedAt: idx.syncedAt });
  } catch (e) {
    logError('rulehound rules failed', e);
    return internalError(c, `rulehound_rules_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});

rulehoundRouter.get('/rulehound/rule/:id', async (c) => {
  try {
    const idx = await loadRulehoundIndex(c.env.ASSETS);
    const rule = getRulehoundRule(idx, c.req.param('id'));
    if (!rule) return notFound(c, `Rule '${c.req.param('id')}' not found`);
    return c.json({ rule, source: idx.source, sourceUrl: idx.sourceUrl });
  } catch (e) {
    logError('rulehound rule failed', e);
    return internalError(c, `rulehound_rule_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});
