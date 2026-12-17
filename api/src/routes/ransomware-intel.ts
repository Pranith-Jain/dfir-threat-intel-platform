/**
 * Unified Ransomware Intelligence REST surface.
 *
 * Composes the static ASSETS manifests (breach-watch, ransomware-groups,
 * breach.house, RansomScope) plus the cron-warmed recent-claims payload into
 * one coherent read model for the Ransomware Hub SPA. All handlers are GET,
 * read-only, and sit under the global /api/v1/* auth/rate-limit chain.
 *
 *   GET /ransomware-intel/             overview KPIs + top lists + trends
 *   GET /ransomware-intel/victims      unified victims (live + breachhouse + ransomscope)
 *   GET /ransomware-intel/groups       merged group directory
 *   GET /ransomware-intel/groups/:slug group detail (+ cross-source refs)
 *   GET /ransomware-intel/countries    merged country totals
 *   GET /ransomware-intel/industries   sector / industry rollup
 *   GET /ransomware-intel/ttps         techniques + detections + CVEs
 *   GET /ransomware-intel/iocs         threat indicators
 *   GET /ransomware-intel/breaches     unified breach ledger
 *   GET /ransomware-intel/sources      source/licence/attribution registry
 *   GET /ransomware-intel/search       cross-entity search
 *   GET /ransomware-intel/stats        manifest loader cache stats
 *
 * IMPORTANT: never call fetchRansomwareRecent() from this router. On the free
 * plan the 9-upstream merge exceeds the request CPU budget. The recent payload
 * is read from the warmed Cache API slot, with the KV last-good slot as the
 * cross-colo fallback (same chain as the /api/v1/ransomware-recent route).
 */
import { Hono } from 'hono';
import type { Context } from 'hono';
import type { Env } from '../env';
import { logError } from '../lib/logger';
import { internalError, notFound } from '../lib/api-error';
import { readLastGood } from '../lib/lastgood';
import { RANSOMWARE_LASTGOOD_KV_KEY, RANSOMWARE_RECENT_CACHE_KEY } from './ransomware-recent';
import { loadBwIndex, bwCacheStats } from '../lib/breach-watch-manifest';
import {
  loadRansomwareGroupsIndex,
  getRansomwareGroup,
  ransomwareGroupsCacheStats,
} from '../lib/ransomware-groups-manifest';
import {
  loadBreachHouseIndex,
  loadBhVictims,
  loadBhGroups,
  loadBhBreaches,
  loadBhLeads,
  loadBhStealers,
  loadBhSectors,
  loadBhCountries,
  breachHouseCacheStats,
} from '../lib/breachhouse-manifest';
import {
  loadRansomScopeIndex,
  loadRscGroups,
  loadRscVictims,
  loadRscIocs,
  loadRscCves,
  loadRscDetections,
  loadRscTechniques,
  ransomScopeCacheStats,
} from '../lib/ransomscope-manifest';
import {
  buildOverview,
  buildVictims,
  listIntelGroups,
  getIntelGroupDetail,
  listIntelCountries,
  listIntelIndustries,
  buildTtps,
  listIntelIocs,
  listIntelBreaches,
  buildSources,
  searchIntel,
  type RecentPayload,
  type IntelGroupSort,
  type IntelGroupSource,
  type IntelVictimOrigin,
  type IntelBreachSource,
  type IntelBreachKind,
} from '../lib/ransomware-intel';

export const ransomwareIntelRouter = new Hono<{ Bindings: Env }>();

const JSON_HEADERS = { 'cache-control': 'public, max-age=600' } as const;
const LIVE_HEADERS = { 'cache-control': 'public, max-age=120, stale-while-revalidate=300' } as const;

function numParam(raw: string | undefined): number | undefined {
  if (raw === undefined || raw === '') return undefined;
  const n = Number(raw);
  return Number.isFinite(n) ? n : undefined;
}

function daysParam(raw: string | undefined, fallback = 7): number {
  const n = numParam(raw);
  if (n === undefined || n <= 0) return fallback;
  return Math.min(Math.floor(n), 365);
}

function oneOf<T extends string>(raw: string | undefined, allowed: readonly T[]): T | undefined {
  return raw && (allowed as readonly string[]).includes(raw) ? (raw as T) : undefined;
}

const GROUP_SORTS: readonly IntelGroupSort[] = ['recent', 'name', 'victims', 'total', 'targets'];
const GROUP_SOURCES: readonly IntelGroupSource[] = ['directory', 'breachhouse', 'breach-watch', 'ransomscope', 'live'];
const VICTIM_SOURCES: readonly IntelVictimOrigin[] = ['live', 'breachhouse', 'ransomscope'];
const BREACH_SOURCES: readonly IntelBreachSource[] = ['breach-watch', 'breachhouse'];
const BREACH_KINDS: readonly IntelBreachKind[] = ['breach', 'lead', 'stealer'];

/**
 * Read the cron-warmed recent-claims payload: Cache API first, KV last-good
 * second. Returns null when neither holds a non-empty payload — callers
 * degrade gracefully (overview/live views fall back to static manifests)
 * instead of rebuilding the merged feed inline.
 */
async function loadRecentPayload(env: Env): Promise<RecentPayload | null> {
  try {
    const cache = (caches as unknown as { default?: Cache }).default;
    if (cache) {
      const hit = await cache.match(new Request(RANSOMWARE_RECENT_CACHE_KEY));
      if (hit) {
        const body = (await hit.json()) as RecentPayload;
        if (body && Array.isArray(body.victims) && body.victims.length > 0) return body;
      }
    }
  } catch {
    /* fall through to KV */
  }
  try {
    const lastGood = await readLastGood<RecentPayload>(env, RANSOMWARE_LASTGOOD_KV_KEY, { keyPrefix: '' });
    if (lastGood && Array.isArray(lastGood.victims) && lastGood.victims.length > 0) return lastGood;
  } catch {
    /* degrade to static-only */
  }
  return null;
}

async function overviewHandler(c: Context<{ Bindings: Env }>): Promise<Response> {
  try {
    const days = daysParam(c.req.query('days'));
    const [bw, rg, bh, bhCountries, rsc, recent] = await Promise.all([
      loadBwIndex(c.env.ASSETS),
      loadRansomwareGroupsIndex(c.env.ASSETS),
      loadBreachHouseIndex(c.env.ASSETS),
      loadBhCountries(c.env.ASSETS),
      loadRansomScopeIndex(c.env.ASSETS),
      loadRecentPayload(c.env),
    ]);
    const body = buildOverview({ bw, rg, bh, bhCountries, rsc, recent, days });
    return c.json(body, 200, LIVE_HEADERS);
  } catch (e) {
    logError('ransomware-intel overview failed', e);
    return internalError(c, `ransomware_intel_overview_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
}

ransomwareIntelRouter.get('/ransomware-intel', overviewHandler);
ransomwareIntelRouter.get('/ransomware-intel/', overviewHandler);

ransomwareIntelRouter.get('/ransomware-intel/victims', async (c) => {
  try {
    const [recent, bhVictims, rscVictims] = await Promise.all([
      loadRecentPayload(c.env),
      loadBhVictims(c.env.ASSETS),
      loadRscVictims(c.env.ASSETS),
    ]);
    const source = oneOf(c.req.query('source'), VICTIM_SOURCES) ?? 'all';
    const body = buildVictims(
      { recent, bhVictims, rscVictims },
      {
        q: c.req.query('q') || undefined,
        group: c.req.query('group') || undefined,
        sector: c.req.query('sector') || undefined,
        country: c.req.query('country') || undefined,
        days: numParam(c.req.query('days')),
        source,
        limit: numParam(c.req.query('limit')),
        offset: numParam(c.req.query('offset')),
      }
    );
    return c.json(body, 200, LIVE_HEADERS);
  } catch (e) {
    logError('ransomware-intel victims failed', e);
    return internalError(c, `ransomware_intel_victims_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});

ransomwareIntelRouter.get('/ransomware-intel/groups', async (c) => {
  try {
    const [rg, bhGroups, bw, rscGroups, recent] = await Promise.all([
      loadRansomwareGroupsIndex(c.env.ASSETS),
      loadBhGroups(c.env.ASSETS),
      loadBwIndex(c.env.ASSETS),
      loadRscGroups(c.env.ASSETS),
      loadRecentPayload(c.env),
    ]);
    const body = listIntelGroups(
      { rg, bhGroups, bwGroups: bw.groups, rscGroups, recent },
      {
        q: c.req.query('q') || undefined,
        status: oneOf(c.req.query('status'), ['online', 'offline', 'unknown'] as const),
        activeWeek: c.req.query('active_week') === 'true',
        hasProfile: c.req.query('has_profile') === 'true',
        source: oneOf(c.req.query('source'), GROUP_SOURCES),
        sort: oneOf(c.req.query('sort'), GROUP_SORTS) ?? 'recent',
        limit: numParam(c.req.query('limit')),
        offset: numParam(c.req.query('offset')),
      }
    );
    return c.json(body, 200, LIVE_HEADERS);
  } catch (e) {
    logError('ransomware-intel groups failed', e);
    return internalError(c, `ransomware_intel_groups_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});

ransomwareIntelRouter.get('/ransomware-intel/groups/:slug', async (c) => {
  const slug = c.req.param('slug').toLowerCase();
  try {
    const [rg, bhGroups, bw, rscGroups, recent, directoryBody] = await Promise.all([
      loadRansomwareGroupsIndex(c.env.ASSETS),
      loadBhGroups(c.env.ASSETS),
      loadBwIndex(c.env.ASSETS),
      loadRscGroups(c.env.ASSETS),
      loadRecentPayload(c.env),
      getRansomwareGroup(c.env.ASSETS, slug),
    ]);
    const detail = getIntelGroupDetail({
      rg,
      bhGroups,
      bwGroups: bw.groups,
      rscGroups,
      recent,
      directoryBody,
      slug,
    });
    if (!detail) return notFound(c, `ransomware_group_not_found: ${slug}`);
    return c.json(detail, 200, LIVE_HEADERS);
  } catch (e) {
    logError('ransomware-intel group detail failed', e);
    return internalError(c, `ransomware_intel_group_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});

ransomwareIntelRouter.get('/ransomware-intel/countries', async (c) => {
  try {
    const [bhCountries, bw] = await Promise.all([loadBhCountries(c.env.ASSETS), loadBwIndex(c.env.ASSETS)]);
    const body = listIntelCountries(
      { bhCountries, bw },
      {
        q: c.req.query('q') || undefined,
        limit: numParam(c.req.query('limit')),
        offset: numParam(c.req.query('offset')),
      }
    );
    return c.json(body, 200, JSON_HEADERS);
  } catch (e) {
    logError('ransomware-intel countries failed', e);
    return internalError(c, `ransomware_intel_countries_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});

ransomwareIntelRouter.get('/ransomware-intel/industries', async (c) => {
  try {
    const [bhSectors, recent] = await Promise.all([loadBhSectors(c.env.ASSETS), loadRecentPayload(c.env)]);
    const body = listIntelIndustries(
      { bhSectors, recent, days: daysParam(c.req.query('days')) },
      {
        q: c.req.query('q') || undefined,
        limit: numParam(c.req.query('limit')),
        offset: numParam(c.req.query('offset')),
      }
    );
    return c.json(body, 200, LIVE_HEADERS);
  } catch (e) {
    logError('ransomware-intel industries failed', e);
    return internalError(c, `ransomware_intel_industries_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});

ransomwareIntelRouter.get('/ransomware-intel/ttps', async (c) => {
  try {
    const [index, techniques, detections, cves] = await Promise.all([
      loadRansomScopeIndex(c.env.ASSETS),
      loadRscTechniques(c.env.ASSETS),
      loadRscDetections(c.env.ASSETS),
      loadRscCves(c.env.ASSETS),
    ]);
    const body = buildTtps(
      { index, techniques, detections, cves },
      {
        q: c.req.query('q') || undefined,
        tactic: c.req.query('tactic') || undefined,
        ruleType: c.req.query('ruleType') || c.req.query('rule_type') || undefined,
        group: c.req.query('group') || undefined,
        limit: numParam(c.req.query('limit')),
        offset: numParam(c.req.query('offset')),
        detectionLimit: numParam(c.req.query('detection_limit')),
        cveLimit: numParam(c.req.query('cve_limit')),
      }
    );
    return c.json(body, 200, JSON_HEADERS);
  } catch (e) {
    logError('ransomware-intel ttps failed', e);
    return internalError(c, `ransomware_intel_ttps_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});

ransomwareIntelRouter.get('/ransomware-intel/iocs', async (c) => {
  try {
    const [index, iocs] = await Promise.all([loadRansomScopeIndex(c.env.ASSETS), loadRscIocs(c.env.ASSETS)]);
    const body = listIntelIocs(
      { iocs, counts: index.counts },
      {
        q: c.req.query('q') || undefined,
        type: c.req.query('type') || undefined,
        group: c.req.query('group') || undefined,
        limit: numParam(c.req.query('limit')),
        offset: numParam(c.req.query('offset')),
      }
    );
    return c.json(body, 200, JSON_HEADERS);
  } catch (e) {
    logError('ransomware-intel iocs failed', e);
    return internalError(c, `ransomware_intel_iocs_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});

ransomwareIntelRouter.get('/ransomware-intel/breaches', async (c) => {
  try {
    const [bw, bhBreaches, bhLeads, bhStealers] = await Promise.all([
      loadBwIndex(c.env.ASSETS),
      loadBhBreaches(c.env.ASSETS),
      loadBhLeads(c.env.ASSETS),
      loadBhStealers(c.env.ASSETS),
    ]);
    const body = listIntelBreaches(
      { bw, bhBreaches, bhLeads, bhStealers },
      {
        q: c.req.query('q') || undefined,
        source: oneOf(c.req.query('source'), BREACH_SOURCES) ?? 'all',
        kind: oneOf(c.req.query('kind'), BREACH_KINDS) ?? 'all',
        category: c.req.query('category') || undefined,
        severity: c.req.query('severity') || undefined,
        country: c.req.query('country') || undefined,
        group: c.req.query('group') || undefined,
        days: numParam(c.req.query('days')),
        limit: numParam(c.req.query('limit')),
        offset: numParam(c.req.query('offset')),
      }
    );
    return c.json(body, 200, JSON_HEADERS);
  } catch (e) {
    logError('ransomware-intel breaches failed', e);
    return internalError(c, `ransomware_intel_breaches_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});

ransomwareIntelRouter.get('/ransomware-intel/sources', async (c) => {
  try {
    const [bw, rg, bh, rsc, recent] = await Promise.all([
      loadBwIndex(c.env.ASSETS),
      loadRansomwareGroupsIndex(c.env.ASSETS),
      loadBreachHouseIndex(c.env.ASSETS),
      loadRansomScopeIndex(c.env.ASSETS),
      loadRecentPayload(c.env),
    ]);
    const body = buildSources({ bw, rg, bh, rsc, recent });
    return c.json(body, 200, LIVE_HEADERS);
  } catch (e) {
    logError('ransomware-intel sources failed', e);
    return internalError(c, `ransomware_intel_sources_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});

ransomwareIntelRouter.get('/ransomware-intel/search', async (c) => {
  const q = (c.req.query('q') ?? '').trim();
  const limit = numParam(c.req.query('limit'));
  if (!q) {
    return c.json(
      {
        q: '',
        limit: 10,
        groups: [],
        victims: [],
        breaches: [],
        iocs: [],
        techniques: [],
        countries: [],
        industries: [],
        counts: { groups: 0, victims: 0, breaches: 0, iocs: 0, techniques: 0, countries: 0, industries: 0 },
      },
      200,
      LIVE_HEADERS
    );
  }
  try {
    const [
      bw,
      rg,
      bh,
      bhVictims,
      bhGroups,
      bhBreaches,
      bhLeads,
      bhStealers,
      bhCountries,
      bhSectors,
      rsc,
      rscGroups,
      rscVictims,
      rscTechniques,
      rscIocs,
      recent,
    ] = await Promise.all([
      loadBwIndex(c.env.ASSETS),
      loadRansomwareGroupsIndex(c.env.ASSETS),
      loadBreachHouseIndex(c.env.ASSETS),
      loadBhVictims(c.env.ASSETS),
      loadBhGroups(c.env.ASSETS),
      loadBhBreaches(c.env.ASSETS),
      loadBhLeads(c.env.ASSETS),
      loadBhStealers(c.env.ASSETS),
      loadBhCountries(c.env.ASSETS),
      loadBhSectors(c.env.ASSETS),
      loadRansomScopeIndex(c.env.ASSETS),
      loadRscGroups(c.env.ASSETS),
      loadRscVictims(c.env.ASSETS),
      loadRscTechniques(c.env.ASSETS),
      loadRscIocs(c.env.ASSETS),
      loadRecentPayload(c.env),
    ]);
    const body = searchIntel(
      {
        bw,
        rg,
        bh,
        recent,
        bhVictims,
        bhGroups,
        bhBreaches,
        bhLeads,
        bhStealers,
        bhCountries,
        bhSectors,
        rsc,
        rscGroups,
        rscVictims,
        rscTechniques,
        rscIocs,
      },
      q,
      limit
    );
    return c.json(body, 200, LIVE_HEADERS);
  } catch (e) {
    logError('ransomware-intel search failed', e);
    return internalError(c, `ransomware_intel_search_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});

ransomwareIntelRouter.get('/ransomware-intel/stats', async (c) => {
  try {
    const recent = await loadRecentPayload(c.env);
    return c.json(
      {
        cache: {
          breachWatch: bwCacheStats(),
          ransomwareGroups: ransomwareGroupsCacheStats(),
          breachHouse: breachHouseCacheStats(),
          ransomScope: ransomScopeCacheStats(),
        },
        recent: {
          available: Boolean(recent),
          generatedAt: recent?.generated_at ?? null,
          source: recent?.source ?? null,
          victims: recent?.victims.length ?? 0,
        },
      },
      200,
      JSON_HEADERS
    );
  } catch (e) {
    logError('ransomware-intel stats failed', e);
    return internalError(c, `ransomware_intel_stats_failed: ${e instanceof Error ? e.message : String(e)}`);
  }
});
