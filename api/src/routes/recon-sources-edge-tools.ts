/** Recon-sources REST surface.
 *
 *  Manifest reads (mirror/deep-link data): /recon-sources/  /sources  /sources/:id
 *  /asset-discovery  /detections  /directory  /maxintel  /stats
 *
 *  Live proxies (keyless public APIs, read-only):
 *    offensive.agency — /recon-sources/offensive-agency/status|hosts|hosts/:ip
 *    scanmalware.com  — /recon-sources/scanmalware/recent|search|result/:id
 *  Scan submission is deliberately NOT proxied; use upstream directly.
 */
import { Hono, type Context } from 'hono';
import type { Env } from '../env';
import {
  filterNamedLinks,
  filterReconSources,
  getReconSource,
  loadReconSourcesIndex,
  reconSourcesCacheStats,
} from '../lib/recon-sources-manifest';

export const reconSourcesRouter = new Hono<{ Bindings: Env }>();

const JSON_HEADERS = { 'cache-control': 'public, max-age=600' } as const;
const PROXY_UA = 'pranithjain-recon-sources-proxy/1.0 (+https://pranithjain.qzz.io)';

function clampLimit(raw: string | undefined, fallback: number, max: number): number {
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return fallback;
  return Math.min(Math.floor(n), max);
}

async function proxyJson(c: Context<{ Bindings: Env }>, url: string, maxAge: number) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 10_000);
  try {
    const res = await fetch(url, {
      headers: { 'User-Agent': PROXY_UA, Accept: 'application/json' },
      signal: ctrl.signal,
    });
    const text = await res.text();
    if (!res.ok) {
      return c.json({ error: 'upstream_error', upstreamStatus: res.status }, 502, {
        'cache-control': 'no-store',
      });
    }
    return c.body(text, 200, {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': `public, max-age=${maxAge}`,
      'x-source': 'recon-sources-live-proxy',
    });
  } catch (err) {
    const timedOut = err instanceof Error && err.name === 'AbortError';
    return c.json({ error: timedOut ? 'upstream_timeout' : 'upstream_unreachable' }, timedOut ? 504 : 502, {
      'cache-control': 'no-store',
    });
  } finally {
    clearTimeout(timer);
  }
}

reconSourcesRouter.get('/recon-sources/', async (c) => {
  const idx = await loadReconSourcesIndex(c.env.ASSETS);
  return c.json(
    {
      generatedAt: idx.generatedAt,
      counts: idx.counts,
      sources: idx.sources,
      assetDiscovery: { categories: idx.assetDiscovery.categories, sample: idx.assetDiscovery.entries.slice(0, 24) },
      artexPot: idx.artexPot,
      aiHoneypot: { ...idx.aiHoneypot, detections: idx.aiHoneypot.detections.slice(0, 9) },
      offensiveAgency: { ...idx.offensiveAgency, endpoints: idx.offensiveAgency.endpoints.slice(0, 12) },
      scanmalware: idx.scanmalware,
      vulnlookup: { ...idx.vulnlookup, dashboards: idx.vulnlookup.dashboards.slice(0, 40) },
      offensiveAiIntel: {
        sections: idx.offensiveAiIntel.sections,
        articles: idx.offensiveAiIntel.articles.slice(0, 12),
      },
      artexSh: idx.artexSh,
      hackllm: idx.hackllm,
    },
    200,
    JSON_HEADERS
  );
});

reconSourcesRouter.get('/recon-sources/sources', async (c) => {
  const idx = await loadReconSourcesIndex(c.env.ASSETS);
  const sources = filterReconSources(idx, {
    kind: c.req.query('kind'),
    access: c.req.query('access'),
    q: c.req.query('q'),
    limit: clampLimit(c.req.query('limit'), 50, 100),
  });
  return c.json({ count: sources.length, sources }, 200, JSON_HEADERS);
});

reconSourcesRouter.get('/recon-sources/sources/:id', async (c) => {
  const idx = await loadReconSourcesIndex(c.env.ASSETS);
  const source = getReconSource(idx, c.req.param('id'));
  if (!source) return c.json({ error: 'source_not_found' }, 404, JSON_HEADERS);
  const sections: Record<string, unknown> = {};
  if (source.id === 'awesome-asset-discovery') sections.assetDiscovery = idx.assetDiscovery;
  if (source.id === 'artexpot') sections.artexPot = idx.artexPot;
  if (source.id === 'ai-honeypot') sections.aiHoneypot = idx.aiHoneypot;
  if (source.id === 'offensive-agency') sections.offensiveAgency = idx.offensiveAgency;
  if (source.id === 'scanmalware') sections.scanmalware = idx.scanmalware;
  if (source.id === 'vulnlookup-ndaal') sections.vulnlookup = idx.vulnlookup;
  if (source.id === 'offensive-ai-intel') sections.offensiveAiIntel = idx.offensiveAiIntel;
  if (source.id === 'artex-sh') sections.artexSh = idx.artexSh;
  if (source.id === 'osint-link') sections.osintLink = idx.osintLink;
  if (source.id === 'maxintel') sections.maxintel = idx.maxintel;
  if (source.id === 'aitmpl') sections.aitmpl = idx.aitmpl;
  if (source.id === 'hackllm') sections.hackllm = idx.hackllm;
  return c.json({ source, ...sections }, 200, JSON_HEADERS);
});

reconSourcesRouter.get('/recon-sources/asset-discovery', async (c) => {
  const idx = await loadReconSourcesIndex(c.env.ASSETS);
  const entries = filterNamedLinks(idx.assetDiscovery.entries, {
    category: c.req.query('category'),
    q: c.req.query('q'),
    limit: clampLimit(c.req.query('limit'), 200, 500),
  });
  return c.json(
    {
      count: entries.length,
      total: idx.counts.assetDiscoveryEntries,
      categories: idx.assetDiscovery.categories,
      entries,
    },
    200,
    JSON_HEADERS
  );
});

reconSourcesRouter.get('/recon-sources/detections', async (c) => {
  const idx = await loadReconSourcesIndex(c.env.ASSETS);
  const limit = clampLimit(c.req.query('limit'), 50, 200);
  return c.json(
    {
      count: Math.min(limit, idx.aiHoneypot.detections.length),
      feedUrl: idx.aiHoneypot.feedUrl,
      detections: idx.aiHoneypot.detections.slice(0, limit),
    },
    200,
    JSON_HEADERS
  );
});

reconSourcesRouter.get('/recon-sources/directory', async (c) => {
  const idx = await loadReconSourcesIndex(c.env.ASSETS);
  const entries = filterNamedLinks(idx.osintLink.entries, {
    category: c.req.query('category'),
    q: c.req.query('q'),
    limit: clampLimit(c.req.query('limit'), 200, 500),
  });
  return c.json(
    { count: entries.length, total: idx.counts.osintLinkEntries, categories: idx.osintLink.categories, entries },
    200,
    JSON_HEADERS
  );
});

reconSourcesRouter.get('/recon-sources/maxintel', async (c) => {
  const idx = await loadReconSourcesIndex(c.env.ASSETS);
  const tools = filterNamedLinks(idx.maxintel.tools, {
    category: c.req.query('category'),
    q: c.req.query('q'),
    limit: clampLimit(c.req.query('limit'), 200, 500),
  });
  return c.json(
    { count: tools.length, total: idx.counts.maxintelTools, categories: idx.maxintel.categories, tools },
    200,
    JSON_HEADERS
  );
});

reconSourcesRouter.get('/recon-sources/stats', async (c) => {
  const idx = await loadReconSourcesIndex(c.env.ASSETS);
  return c.json(
    { generatedAt: idx.generatedAt, counts: idx.counts, cache: reconSourcesCacheStats() },
    200,
    JSON_HEADERS
  );
});

// ── Live proxies ──────────────────────────────────────────────────────────

const OA_PARAMS = [
  'scope',
  'agent',
  'level',
  'country',
  'asn',
  'org',
  'kind',
  'cluster',
  'c2',
  'c2_name',
  'multi',
  'has_domain',
  'port',
  'cidr',
  'domain',
  'q',
  'sort',
  'order',
  'offset',
] as const;

reconSourcesRouter.get('/recon-sources/offensive-agency/status', async (c) =>
  proxyJson(c, 'https://www.offensive.agency/api/v1/status', 3600)
);

reconSourcesRouter.get('/recon-sources/offensive-agency/hosts', async (c) => {
  const params = new URLSearchParams();
  for (const key of OA_PARAMS) {
    const v = c.req.query(key);
    if (v) params.set(key, v.slice(0, 200));
  }
  params.set('limit', String(clampLimit(c.req.query('limit'), 50, 500)));
  return proxyJson(c, `https://www.offensive.agency/api/v1/hosts?${params.toString()}`, 900);
});

reconSourcesRouter.get('/recon-sources/offensive-agency/hosts/:ip', async (c) => {
  const ip = c.req.param('ip');
  if (!/^[0-9a-fA-F:.]+$/.test(ip) || ip.length > 45) {
    return c.json({ error: 'invalid_ip' }, 400, { 'cache-control': 'no-store' });
  }
  return proxyJson(c, `https://www.offensive.agency/api/v1/hosts/${encodeURIComponent(ip)}`, 900);
});

reconSourcesRouter.get('/recon-sources/scanmalware/recent', async (c) => {
  const limit = clampLimit(c.req.query('limit'), 20, 100);
  const page = clampLimit(c.req.query('page'), 1, 10_000);
  return proxyJson(c, `https://scanmalware.com/api/v1/recent?limit=${limit}&page=${page}`, 300);
});

reconSourcesRouter.get('/recon-sources/scanmalware/search', async (c) => {
  const q = (c.req.query('q') ?? '').trim();
  if (!q || q.length > 200) return c.json({ error: 'q_required' }, 400, { 'cache-control': 'no-store' });
  const limit = clampLimit(c.req.query('limit'), 20, 100);
  return proxyJson(c, `https://scanmalware.com/api/v1/search?q=${encodeURIComponent(q)}&limit=${limit}`, 300);
});

reconSourcesRouter.get('/recon-sources/scanmalware/result/:id', async (c) => {
  const id = c.req.param('id');
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id)) {
    return c.json({ error: 'invalid_scan_id' }, 400, { 'cache-control': 'no-store' });
  }
  return proxyJson(c, `https://scanmalware.com/api/v1/result/${id}`, 300);
});
