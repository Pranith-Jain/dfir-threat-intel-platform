/**
 * SecurityContext — keyless live enrichment REST surface.
 *
 * Upstream is https://api.securitycontext.com (verified with REA: the same
 * dataset as the Streamable-HTTP MCP server at mcp.securitycontext.com, 60
 * req/min per IP, 429 with Retry-After). All reads are cached L1 Cache API +
 * L2 KV/Upstash so the anonymous allowance is shared across colos. The one
 * mutating call (`POST /v1/scans`) is admin-gated.
 *
 * Routes (under /api/v1/securitycontext/, key-gated by the global chain):
 *   GET  /securitycontext/                       — dataset index + provenance
 *   GET  /securitycontext/tools                  — upstream tool definitions
 *   GET  /securitycontext/guide                  — filter/sort/facet reference
 *   GET  /securitycontext/repositories           — repository list (filters)
 *   GET  /securitycontext/repository/:owner/:name — one repository's whole report
 *   GET  /securitycontext/organizations
 *   GET  /securitycontext/organization/:org
 *   GET  /securitycontext/packages
 *   GET  /securitycontext/package/*              — ecosystem/name (scoped npm ok)
 *   GET  /securitycontext/libraries
 *   GET  /securitycontext/cves
 *   GET  /securitycontext/cve/:cve
 *   GET  /securitycontext/products
 *   GET  /securitycontext/product/:vendor/:product/versions/:version
 *   GET  /securitycontext/stack?p=...            — up to 50 package versions
 *   POST /securitycontext/stack                  — up to 500 (admin)
 *   GET  /securitycontext/security-fixes
 *   GET  /securitycontext/feed                   — 30-day escalation JSON feed
 *   GET  /securitycontext/health                 — local cache stats
 *   POST /securitycontext/scan                   — start an upstream scan (admin)
 */
import { Hono } from 'hono';
import type { Context } from 'hono';
import type { Env } from '../env';
import { logError } from '../lib/logger';
import { kvBackedGet, kvBackedPut } from '../lib/route-cache';
import { requireAdmin } from '../lib/admin-auth';
import {
  securityContextQuery,
  securityContextCacheStats,
  SecurityContextError,
  type SecurityContextEndpoint,
  type SecurityContextArgs,
  type SecurityContextResult,
} from '../lib/securitycontext';

export const securityContextRouter = new Hono<{ Bindings: Env }>();

type C = Context<{ Bindings: Env }>;

function cacheKey(endpoint: SecurityContextEndpoint, args: SecurityContextArgs): string {
  const stable = JSON.stringify({
    value: args.value,
    value2: args.value2,
    version: args.version,
    params: args.params,
    body: args.body,
  });
  // Djb2 — short, deterministic, avoids leaking arbitrary upstream query text
  // into KV key names.
  let h = 5381;
  for (let i = 0; i < stable.length; i++) h = ((h << 5) + h + stable.charCodeAt(i)) | 0;
  return `securitycontext:v1:${endpoint}:${(h >>> 0).toString(36)}`;
}

function paramsFrom(c: C, allowed: string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const key of allowed) {
    const v = c.req.query(key);
    if (v) out[key] = v;
  }
  return out;
}

function errorResponse(c: C, e: unknown): Response {
  if (e instanceof SecurityContextError) {
    const headers: Record<string, string> = { 'cache-control': 'no-store' };
    if (e.retryAfter) headers['retry-after'] = e.retryAfter;
    logError('securitycontext upstream error', e);
    return c.json(
      {
        error: e.status === 429 ? 'securitycontext_rate_limited' : 'securitycontext_upstream_error',
        status: e.status,
        message: e.message,
        retry_after: e.retryAfter,
        docs: 'https://api.securitycontext.com',
      },
      (e.status === 400 || e.status === 429 ? e.status : 502) as 400,
      headers
    );
  }
  logError('securitycontext failed', e);
  return c.json({ error: 'securitycontext_failed', message: e instanceof Error ? e.message : String(e) }, 500);
}

/** Cached GET wrapper. A 429 is never cached — the allowance reset must be visible. */
async function cachedGet(
  c: C,
  endpoint: SecurityContextEndpoint,
  args: SecurityContextArgs,
  ttl: number
): Promise<Response> {
  const key = cacheKey(endpoint, args);
  try {
    const hit = await kvBackedGet<SecurityContextResult>(c.env, key, ttl);
    if (hit.value) {
      return c.json(hit.value.data, 200, {
        'x-source': `securitycontext-${hit.source}`,
        'x-upstream-url': hit.value.url,
        'cache-control': `public, max-age=${Math.min(ttl, 300)}`,
      });
    }
    const live = await securityContextQuery(endpoint, args);
    await kvBackedPut(c.env, key, live, ttl, (p) => c.executionCtx.waitUntil(p));
    return c.json(live.data, 200, {
      'x-source': 'securitycontext-live',
      'x-upstream-url': live.url,
      'cache-control': 'no-store',
    });
  } catch (e) {
    return errorResponse(c, e);
  }
}

const LIST_PARAMS = [
  'q',
  'organization',
  'company',
  'contributor',
  'finding',
  'exploit',
  'severity',
  'min_stars',
  'pushed_since',
  'cve',
  'advisory',
  'package',
  'library',
  'bundled_in',
  'upstream',
  'runtime',
  'context',
  'signal',
  'sort',
  'cursor',
  'limit',
  'facets',
  'fields',
  'include',
  'ecosystem',
  'vendor',
  'product',
  'cwe',
  'file',
  'class',
  'repository',
  'since',
  'until',
  'disclosed',
  'changed',
  'format',
];

securityContextRouter.get('/securitycontext/', (c) =>
  cachedGet(c, 'index', { params: paramsFrom(c, ['signal']) }, 1800)
);
securityContextRouter.get('/securitycontext/tools', (c) => cachedGet(c, 'tools', {}, 86_400));
securityContextRouter.get('/securitycontext/guide', (c) => cachedGet(c, 'guide', {}, 86_400));

securityContextRouter.get('/securitycontext/repositories', (c) =>
  cachedGet(c, 'repositories', { params: paramsFrom(c, LIST_PARAMS) }, 600)
);
securityContextRouter.get('/securitycontext/repository/:owner/:name', (c) =>
  cachedGet(
    c,
    'repository',
    { value: `${c.req.param('owner')}/${c.req.param('name')}`, params: paramsFrom(c, ['include', 'fields']) },
    1800
  )
);

securityContextRouter.get('/securitycontext/organizations', (c) =>
  cachedGet(c, 'organizations', { params: paramsFrom(c, LIST_PARAMS) }, 600)
);
securityContextRouter.get('/securitycontext/organization/:org', (c) =>
  cachedGet(c, 'organization', { value: c.req.param('org'), params: paramsFrom(c, ['include', 'fields']) }, 1800)
);

securityContextRouter.get('/securitycontext/packages', (c) =>
  cachedGet(c, 'packages', { params: paramsFrom(c, LIST_PARAMS) }, 600)
);
// Wildcard so scoped npm names (`@scope/pkg`) keep their slash.
securityContextRouter.get('/securitycontext/package/*', (c) =>
  cachedGet(
    c,
    'package',
    { value: (c.req.param('*') ?? '').replace(/^\/+/, ''), params: paramsFrom(c, ['include', 'fields']) },
    1800
  )
);

securityContextRouter.get('/securitycontext/libraries', (c) =>
  cachedGet(c, 'libraries', { params: paramsFrom(c, LIST_PARAMS) }, 600)
);
securityContextRouter.get('/securitycontext/library/:name', (c) =>
  cachedGet(c, 'library', { value: c.req.param('name') }, 1800)
);

securityContextRouter.get('/securitycontext/cves', (c) =>
  cachedGet(c, 'cves', { params: paramsFrom(c, LIST_PARAMS) }, 600)
);
securityContextRouter.get('/securitycontext/cve/:cve', (c) =>
  cachedGet(c, 'cve', { value: c.req.param('cve'), params: paramsFrom(c, ['include', 'fields']) }, 1800)
);

securityContextRouter.get('/securitycontext/products', (c) =>
  cachedGet(c, 'products', { params: paramsFrom(c, LIST_PARAMS) }, 600)
);
securityContextRouter.get('/securitycontext/product/:vendor/:product/versions/:version', (c) =>
  cachedGet(
    c,
    'productVersion',
    {
      value: `${c.req.param('vendor')}/${c.req.param('product')}`,
      version: c.req.param('version'),
    },
    1800
  )
);

securityContextRouter.get('/securitycontext/stack', (c) =>
  cachedGet(c, 'stack', { params: paramsFrom(c, ['p', 'include']) }, 900)
);
securityContextRouter.post('/securitycontext/stack', async (c) => {
  const admin = requireAdmin(c);
  if ('error' in admin) return admin.error;
  try {
    const body = await c.req.json<{ packages?: string[] }>();
    if (!Array.isArray(body.packages) || body.packages.length === 0 || body.packages.length > 500) {
      return c.json({ error: 'invalid_packages', message: 'packages must be an array of 1-500 entries' }, 400);
    }
    const live = await securityContextQuery('stack', { body: { packages: body.packages } });
    return c.json(live.data, 200, { 'x-source': 'securitycontext-live', 'cache-control': 'no-store' });
  } catch (e) {
    return errorResponse(c, e);
  }
});

securityContextRouter.get('/securitycontext/security-fixes', (c) =>
  cachedGet(c, 'securityFixes', { params: paramsFrom(c, LIST_PARAMS) }, 900)
);
securityContextRouter.get('/securitycontext/feed', (c) =>
  cachedGet(
    c,
    'feed',
    { params: paramsFrom(c, ['changed', 'severity', 'exploit', 'ecosystem', 'vendor', 'product', 'format']) },
    900
  )
);

securityContextRouter.get('/securitycontext/health', (c) =>
  c.json({
    ok: true,
    upstream: 'https://api.securitycontext.com',
    authentication: 'none (60 req/min per IP)',
    docs: 'https://securitycontext.com/docs#connect',
    cache: securityContextCacheStats(),
  })
);

/** Starting a scan spends an upstream quota slot (3/hour/IP) — admin only. */
securityContextRouter.post('/securitycontext/scan', async (c) => {
  const admin = requireAdmin(c);
  if ('error' in admin) return admin.error;
  try {
    const body = await c.req.json<{ repository?: string }>();
    if (!body.repository || !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(body.repository)) {
      return c.json({ error: 'invalid_repository', message: 'repository must be "owner/name"' }, 400);
    }
    const live = await securityContextQuery('scan', { body: { repository: body.repository } });
    return c.json(live.data, 200, { 'x-source': 'securitycontext-live', 'cache-control': 'no-store' });
  } catch (e) {
    return errorResponse(c, e);
  }
});
