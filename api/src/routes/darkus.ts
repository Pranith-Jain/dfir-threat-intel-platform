/** Darkus REST surface — the working in-site reimplementation of the Darkus
 *  onion-search tool (GPL-3.0 upstream, original TypeScript here).
 *
 *  GET  /darkus/engines     engine catalog + Tor/clear-web boundary
 *  POST /darkus/search      live Ahmia clear-web search; .onion engines return
 *                           a liveOnly response with a deep link (no Tor egress)
 *  POST /darkus/blacklist   MD5-of-URL check against Ahmia's public banned list
 *  POST /darkus/report      local txt/md/html/dk report serialisation
 *  GET  /darkus/stats       engine + command counts
 *
 *  All upstream calls are read-only GETs with a hard timeout. No scan/tasking
 *  or mutating endpoint is exposed.
 */
import { Hono } from 'hono';
import type { Env } from '../env';
import {
  DARKUS_BLACKLIST,
  DARKUS_COMMANDS,
  DARKUS_ENGINES,
  darkusStats,
  isBanned,
  md5Hex,
  parseEngineResults,
  renderReport,
  searchUrlFor,
  type DarkusReportFormat,
  type DarkusResult,
} from '../lib/darkus';

export const darkusRouter = new Hono<{ Bindings: Env }>();

const JSON_HEADERS = { 'cache-control': 'public, max-age=300' } as const;
const UA = 'pranithjain-darkus-proxy/1.0 (+https://pranithjain.qzz.io)';
const FORMATS: DarkusReportFormat[] = ['txt', 'md', 'html', 'dk'];

async function fetchText(url: string): Promise<{ ok: boolean; status: number; text: string; timedOut: boolean }> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 10_000);
  try {
    const res = await fetch(url, {
      headers: { 'User-Agent': UA, Accept: 'text/html, text/plain' },
      signal: ctrl.signal,
    });
    return { ok: res.ok, status: res.status, text: await res.text(), timedOut: false };
  } catch (err) {
    return { ok: false, status: 0, text: '', timedOut: err instanceof Error && err.name === 'AbortError' };
  } finally {
    clearTimeout(timer);
  }
}

darkusRouter.get('/darkus/engines', (c) =>
  c.json(
    {
      engines: DARKUS_ENGINES,
      blacklist: DARKUS_BLACKLIST,
      commands: DARKUS_COMMANDS,
      stats: darkusStats(),
      note: 'Cloudflare Workers cannot egress via Tor — onion engines are live-only and deep-linked.',
    },
    200,
    JSON_HEADERS
  )
);

darkusRouter.post('/darkus/search', async (c) => {
  let body: Record<string, unknown>;
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'invalid_json' }, 400);
  }
  const engine = String(body.engine ?? '')
    .trim()
    .toLowerCase();
  const query = String(body.query ?? '').trim();
  const days = String(body.days ?? '7');
  if (!DARKUS_ENGINES.some((e) => e.id === engine)) return c.json({ error: 'unknown_engine' }, 400);
  if (!query || query.length > 200) return c.json({ error: 'invalid_query' }, 400);
  if (!['1', '7', '30', 'all'].includes(days)) return c.json({ error: 'invalid_days' }, 400);

  const definition = DARKUS_ENGINES.find((e) => e.id === engine)!;
  const url = searchUrlFor(engine, query, days);
  if (!url) {
    return c.json(
      {
        engine: definition.id,
        liveOnly: true,
        reason: definition.note ?? 'Requires a local Tor SOCKS circuit; Workers cannot egress via Tor.',
        deepLink: definition.searchTemplate.replace('{q}', encodeURIComponent(query)).replace('{d}', days),
        upstream: definition.url,
      },
      200,
      JSON_HEADERS
    );
  }

  const res = await fetchText(url);
  if (!res.ok) {
    return c.json(
      { error: res.timedOut ? 'upstream_timeout' : 'upstream_error', status: res.status },
      res.timedOut ? 504 : 502,
      { 'cache-control': 'no-store' }
    );
  }
  const results: DarkusResult[] = parseEngineResults(engine, res.text).slice(0, 100);
  return c.json(
    {
      engine: definition.id,
      query,
      days,
      url,
      count: results.length,
      results,
      attribution:
        'Results parsed from Ahmia’s public clear-web search page; addresses are plain text, not endorsements.',
    },
    200,
    { ...JSON_HEADERS, 'x-source': 'darkus-live-proxy' }
  );
});

darkusRouter.post('/darkus/blacklist', async (c) => {
  let body: Record<string, unknown>;
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'invalid_json' }, 400);
  }
  const url = String(body.url ?? '').trim();
  // Ahmia hashes any URL string, but only absolute http(s) URLs (clear web or
  // .onion) are meaningful inputs here.
  if (!url || url.length > 500 || !/^https?:\/\/[^\s]+$/i.test(url)) {
    return c.json({ error: 'invalid_url' }, 400);
  }
  const hash = md5Hex(url);
  const res = await fetchText(DARKUS_BLACKLIST.clearnet);
  if (!res.ok) {
    return c.json(
      {
        url,
        hash,
        listed: null,
        unavailable: true,
        reason: res.timedOut ? 'upstream_timeout' : `upstream_status_${res.status}`,
      },
      200,
      { 'cache-control': 'no-store' }
    );
  }
  return c.json(
    {
      url,
      hash,
      listed: isBanned(res.text, hash),
      algorithm: DARKUS_BLACKLIST.algorithm,
      source: DARKUS_BLACKLIST.clearnet,
      note: DARKUS_BLACKLIST.note,
    },
    200,
    JSON_HEADERS
  );
});

darkusRouter.post('/darkus/report', async (c) => {
  let body: Record<string, unknown>;
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'invalid_json' }, 400);
  }
  const engineName = String(body.engineName ?? 'Darkus').slice(0, 120);
  const format = String(body.format ?? 'txt') as DarkusReportFormat;
  if (!FORMATS.includes(format)) return c.json({ error: 'invalid_format' }, 400);
  const raw = Array.isArray(body.results) ? body.results : [];
  if (raw.length > 100) return c.json({ error: 'too_many_results' }, 400);
  const results: DarkusResult[] = [];
  for (const r of raw) {
    const item = r as Record<string, unknown>;
    const url = String(item.url ?? '').slice(0, 500);
    if (!url) continue;
    results.push({
      title: String(item.title ?? url).slice(0, 200),
      url,
      description: String(item.description ?? '').slice(0, 500),
      timestamp: item.timestamp == null ? null : String(item.timestamp).slice(0, 40),
      md5: md5Hex(url),
    });
  }
  return c.json({ format, count: results.length, content: renderReport(engineName, results, format) }, 200, {
    'cache-control': 'no-store',
  });
});

darkusRouter.get('/darkus/stats', (c) => c.json(darkusStats(), 200, JSON_HEADERS));
