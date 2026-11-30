#!/usr/bin/env node
/**
 * Mirror VulnSocial's public decision + hub data as a structured reference.
 *
 * REA evidence (Chrome scenario captures, 2026-11-30):
 *  - https://vulnsocial.com/ is server-rendered. The decision object lives in
 *    the Next.js RSC flight stream as `{"variant":"inline","cveId":...}`; we
 *    parse that stream as DATA with a balanced scanner, never execute it.
 *  - The hub pages embed full CVE row arrays in the same stream:
 *    `/` (20 rows), `/poc` (94), `/exploited` (95), plus `/blog` (126 brief
 *    metadata rows), `/vendors` (150) and `/industries` (42).
 *  - /sitemap.xml lists the whole public catalog (52,067 CVE permalinks).
 *  - Detail pages also carry timeseries, CPE, URL indicators, NVD references
 *    and an FAQ object in their flight stream.
 *
 * robots.txt content signals: ai-train=no, search=yes, ai-input=yes. We do not
 * train on this content; we mirror factual fields + links only (no upstream
 * code, CSS, images or article bodies) and deep-link every record upstream.
 *
 * Output: public/data/vulnsocial/{index,hubs,catalog,briefs,vendors,industries}.json
 *         public/data/vulnsocial/cves/<id>.json
 * Run:    node scripts/sync-vulnsocial.mjs [--source-dir <dir>] [--limit N]
 */
import { existsSync, mkdirSync, readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { writeCompactJsonIfChanged, writeJsonIfChanged } from './lib/write-if-changed.mjs';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const OUT = join(ROOT, 'public', 'data', 'vulnsocial');
const SITE = 'https://vulnsocial.com';
const UA = 'Mozilla/5.0 (compatible; pranithjain-sync/1.0; +https://pranithjain.qzz.io)';

/** Max detail pages fetched on a cold start; later runs refresh only stale bodies. */
const DEFAULT_LIMIT = 200;
/** A mirrored decision body is re-fetched at most twice a day. */
const DETAIL_TTL_MS = 12 * 60 * 60 * 1000;
const CONCURRENCY = 5;

const HUBS = [
  { key: 'radar', path: '/' },
  { key: 'poc', path: '/poc' },
  { key: 'exploited', path: '/exploited' },
];
const DIRECTORIES = [
  { key: 'briefs', path: '/blog', arrayKey: 'posts' },
  { key: 'vendors', path: '/vendors', arrayKey: 'vendors' },
  { key: 'industries', path: '/industries', arrayKey: 'industries' },
];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Join the RSC flight strings embedded in a server-rendered page. */
export function flightText(html) {
  const chunks = [];
  const re = /self\.__next_f\.push\(\[1,("(?:[^"\\]|\\.)*")\]\)/g;
  for (const m of String(html ?? '').matchAll(re)) {
    try { chunks.push(JSON.parse(m[1])); } catch { /* skip malformed chunk */ }
  }
  return chunks.join('\n');
}

/** Extract a balanced JSON value starting at `start`, respecting strings. */
export function balancedValue(text, start, open, close) {
  if (text[start] !== open) return null;
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let i = start; i < text.length; i++) {
    const ch = text[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') inString = true;
    else if (ch === open) depth++;
    else if (ch === close) {
      depth--;
      if (depth === 0) {
        try { return JSON.parse(text.slice(start, i + 1)); } catch { return null; }
      }
    }
  }
  return null;
}

/** Extract a balanced JSON object starting at `start` (respecting strings). */
export function balancedObject(text, start) {
  return balancedValue(text, start, '{', '}');
}

/** First array of objects serialized under `"<key>":[` in a flight stream. */
export function extractArray(flight, key) {
  const at = flight.indexOf(`"${key}":[{`);
  if (at < 0) return null;
  return balancedValue(flight, at + key.length + 3, '[', ']');
}

/** Parse the compact decision object and detail-page extras for one CVE. */
export function parseCvePage(html, cveId) {
  const flight = flightText(html);
  const marker = `"cveId":"${cveId}"`;
  let decision = null;
  let idx = -1;
  while ((idx = flight.indexOf(marker, idx + 1)) >= 0) {
    const candidate = balancedObject(flight, flight.lastIndexOf('{', idx));
    if (candidate?.directive) { decision = candidate; break; }
  }
  if (!decision) return null;

  // Plain-English brief: "Severity: … Impact: …" is rendered in the flight
  // stream as a string child. Prefer it over the raw NVD description.
  const briefAt = flight.indexOf('"Severity:');
  let plain = null;
  if (briefAt >= 0) {
    const end = flight.indexOf('"', briefAt + 1);
    if (end > briefAt) {
      try { plain = JSON.parse(`"${flight.slice(briefAt + 1, end)}"`); } catch { plain = null; }
    }
  }

  const timeline = (extractArray(flight, 'days') ?? [])
    .slice(0, 180)
    .map((d) => ({
      date: d.date,
      mentions: d.total_mentions ?? 0,
      poc: d.poc_mentioned_or_linked ?? 0,
      exploit: d.exploit_tool_or_code_specified ?? 0,
      active: d.active_exploitation_reported ?? 0,
      patch: d.patch_or_workaround_mentioned ?? 0,
    }));

  const cpe = (extractArray(flight, 'entries') ?? [])
    .slice(0, 30)
    .map((e) => ({
      uri: e.uri,
      vendor: e.vendor,
      product: e.product,
      version: e.version,
    }))
    .filter((e) => e.uri);

  const artifacts = (extractArray(flight, 'urlIndicators') ?? [])
    .slice(0, 80)
    .map((u) => ({ url: u.url, indicators: u.indicators ?? null }))
    .filter((u) => u.url);

  const references = (extractArray(flight, 'nvdReferences') ?? [])
    .slice(0, 40)
    .map((r) => ({ url: r.url, source: r.source, tags: r.tags ?? [] }))
    .filter((r) => r.url);

  const faq = (extractArray(flight, 'mainEntity') ?? [])
    .slice(0, 6)
    .map((f) => ({ question: f.name, answer: f.acceptedAnswer?.text ?? null }))
    .filter((f) => f.question);

  return {
    id: cveId,
    shareUrl: decision.shareUrl ?? `${SITE}/cve/${cveId}`,
    plainEnglish: plain,
    vendors: decision.summary?.vendors ?? [],
    products: decision.summary?.products ?? [],
    versions: decision.summary?.versions ?? [],
    totalMentions: decision.totalMentions ?? 0,
    totalDays: decision.totalDays ?? 0,
    topClassification: decision.topClassification ?? null,
    cvssScore: decision.cvssScore ?? null,
    cvssSeverity: decision.cvssSeverity ?? null,
    cvssSource: decision.cvssSource ?? null,
    inKev: Boolean(decision.inCisaKev),
    kevDueDate: decision.kevDueDate ?? null,
    activeExploitation: Boolean(decision.hasActiveExploitation),
    exploitCode: Boolean(decision.hasExploitCode),
    poc: Boolean(decision.hasPoc),
    patch: Boolean(decision.hasPatch),
    sla: decision.slaWindow ?? null,
    urgency: decision.urgencyLabel ?? null,
    directive: String(decision.directive).slice(0, 1200),
    pocUrls: (decision.pocUrls ?? []).slice(0, 40).map((u) => String(u).slice(0, 1000)),
    patchUrls: (decision.patchUrls ?? []).slice(0, 40).map((u) => String(u).slice(0, 1000)),
    timeline,
    cpe,
    artifacts,
    references,
    faq,
  };
}

/** CVE ids published on a radar/hub page's RSC payload (legacy helper). */
export function parseHomeIds(html) {
  const flight = flightText(html);
  return [...new Set([...flight.matchAll(/CVE-\d{4}-\d{4,7}/g)].map((m) => m[0]))].slice(0, 60);
}

/** Full row array embedded in a hub page's RSC payload. */
export function parseHubRows(html) {
  return extractArray(flightText(html), 'cves') ?? [];
}

/** Slim metadata rows for /blog, /vendors and /industries. */
export function parseDirectory(html, arrayKey) {
  return extractArray(flightText(html), arrayKey) ?? [];
}

/** Slim CVE permalink catalog from the public sitemap. */
export function parseSitemap(xml) {
  const out = [];
  for (const block of String(xml ?? '').matchAll(/<url>([\s\S]*?)<\/url>/g)) {
    const body = block[1];
    const loc = body.match(/<loc>\s*([^<]+)\s*<\/loc>/)?.[1] ?? '';
    const id = loc.match(/\/cve\/(CVE-\d{4}-\d{4,7})\/?$/)?.[1];
    if (!id) continue;
    const lastmod = body.match(/<lastmod>\s*([^<]+)\s*<\/lastmod>/)?.[1] ?? null;
    out.push({ id, lastmod });
  }
  return out;
}

async function fetchText(url, timeoutMs = 60_000, retries = 1) {
  let last;
  for (let attempt = 0; attempt <= retries; attempt++) {
    try {
      const res = await fetch(url, {
        headers: { 'user-agent': UA },
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return await res.text();
    } catch (e) {
      last = e;
      if (attempt < retries) await sleep(700);
    }
  }
  throw last;
}

/** Concurrency-limited map that keeps its input order. */
async function mapPool(items, size, fn) {
  const results = new Array(items.length);
  let next = 0;
  async function worker() {
    for (;;) {
      const i = next++;
      if (i >= items.length) return;
      results[i] = await fn(items[i], i);
    }
  }
  await Promise.all(Array.from({ length: Math.min(size, items.length) }, worker));
  return results;
}

function slimRow(id, body, hubRows, hubsFor, briefByCve) {
  const upstream = hubRows.find((r) => r.cve === id) ?? {};
  const b = body ?? {};
  return {
    id,
    url: b.shareUrl ?? `${SITE}/cve/${id}`,
    mirrored: Boolean(body),
    urgency: b.urgency ?? null,
    sla: b.sla ?? null,
    cvssScore: b.cvssScore ?? upstream.cvss_score ?? null,
    cvssSeverity: b.cvssSeverity ?? upstream.cvss_severity ?? null,
    cvssSource: b.cvssSource ?? upstream.cvss_source ?? null,
    cvssVersion: upstream.cvss_version ?? null,
    kev: Boolean(b.inKev ?? upstream.in_cisa_kev),
    kevName: upstream.kev_vuln_name ?? null,
    kevDueDate: b.kevDueDate ?? null,
    exploitation: Boolean(b.activeExploitation ?? upstream.has_active_exploitation_signal),
    weaponized: Boolean(b.exploitCode ?? upstream.has_exploit_code_signal),
    poc: Boolean(b.poc ?? upstream.has_poc_signal),
    patch: Boolean(b.patch ?? upstream.has_patch_signal),
    mentions: b.totalMentions || upstream.count || 0,
    days: b.totalDays ?? 0,
    percentile: upstream.rolling_window_percentile ?? null,
    classification: upstream.dominant_classification_label ?? b.topClassification ?? null,
    description: upstream.description ?? null,
    vendors: (b.vendors ?? []).slice(0, 8),
    lastSeen: upstream.last_seen ?? null,
    hubs: hubsFor.get(id) ?? [],
    brief: briefByCve.get(id) ?? null,
    directive: String(b.directive ?? '').slice(0, 220),
  };
}

async function main() {
  const srcArg = process.argv.indexOf('--source-dir');
  const limitArg = process.argv.indexOf('--limit');
  const offline = srcArg > 0 ? process.argv[srcArg + 1] : null;
  const limit = limitArg > 0
    ? Math.max(1, Math.min(Number(process.argv[limitArg + 1]) || DEFAULT_LIMIT, 500))
    : DEFAULT_LIMIT;

  const readOffline = (name) => {
    const file = join(offline, name);
    return existsSync(file) ? readFileSync(file, 'utf8') : null;
  };
  const source = offline
    ? (name, fallback) => readOffline(name) ?? (fallback ? readOffline(fallback) : null)
    : null;

  // Hub pages are the fresh, high-signal source of active CVE ids.
  const hubRows = {};
  for (const hub of HUBS) {
    try {
      const html = offline
        ? source(`${hub.key === 'radar' ? 'home' : hub.key}.html`, 'home.html')
        : await fetchText(`${SITE}${hub.path}`);
      if (!html) throw new Error('no source HTML');
      const rows = parseHubRows(html);
      if (!rows.length) throw new Error('no cves array in flight stream');
      hubRows[hub.key] = rows;
      console.log(`  · ${hub.key}: ${rows.length} rows`);
    } catch (e) {
      console.warn(`  ! hub ${hub.key}: ${e.message}`);
      hubRows[hub.key] = [];
    }
  }

  const directories = {};
  for (const dir of DIRECTORIES) {
    try {
      const html = offline
        ? readOffline(`${dir.key}.html`)
        : await fetchText(`${SITE}${dir.path}`);
      if (!html) throw new Error('no source HTML');
      const rows = parseDirectory(html, dir.arrayKey);
      if (!rows.length) throw new Error(`no ${dir.arrayKey} array`);
      directories[dir.key] = rows;
      console.log(`  · ${dir.key}: ${rows.length} rows`);
    } catch (e) {
      console.warn(`  ! directory ${dir.key}: ${e.message}`);
      directories[dir.key] = [];
    }
  }

  // Generic CVE permalink catalog. A transient upstream failure must not
  // discard the high-signal hub mirror, so this step is best-effort.
  let catalog = [];
  try {
    const xml = offline ? readOffline('sitemap.xml') : await fetchText(`${SITE}/sitemap.xml`, 120_000);
    if (xml) {
      catalog = parseSitemap(xml);
      console.log(`  · catalog: ${catalog.length} CVE permalinks`);
    }
  } catch (e) {
    console.warn(`  ! sitemap: ${e.message}`);
  }

  const briefByCve = new Map();
  for (const post of directories.briefs ?? []) {
    for (const id of [post.cveId, ...(post.cveIds ?? [])].filter(Boolean)) {
      if (!briefByCve.has(id)) briefByCve.set(id, post.slug ?? null);
    }
  }

  const allHubRows = [...Object.values(hubRows).flat()];
  const hubsFor = new Map();
  for (const hub of HUBS) {
    for (const row of hubRows[hub.key] ?? []) {
      if (!hubsFor.has(row.cve)) hubsFor.set(row.cve, []);
      hubsFor.get(row.cve).push(hub.key);
    }
  }
  const activeIds = [...new Set([
    ...allHubRows.map((r) => r.cve),
    ...(briefByCve.keys()),
    ...(offline && readOffline('ids.txt') ? readOffline('ids.txt').split('\n').map((s) => s.trim()).filter(Boolean) : []),
  ])].filter((id) => /^CVE-\d{4}-\d{4,7}$/.test(id));

  // Prefer the highest-signal rows when a cold start needs a cap.
  const weight = new Map();
  for (const row of allHubRows) weight.set(row.cve, (weight.get(row.cve) ?? 0) + (row.count ?? 0) + 1);
  activeIds.sort((a, b) => (weight.get(b) ?? 0) - (weight.get(a) ?? 0) || a.localeCompare(b));

  mkdirSync(join(OUT, 'cves'), { recursive: true });
  const bodyPath = (id) => join(OUT, 'cves', `${id}.json`);
  const readBody = (id) => {
    try { return JSON.parse(readFileSync(bodyPath(id), 'utf8')); } catch { return null; }
  };
  const existing = new Map(activeIds.map((id) => [id, readBody(id)]));
  const now = Date.now();
  const due = activeIds.filter((id) => {
    const b = existing.get(id);
    return !b || now - Date.parse(b.mirroredAt ?? b.fetchedAt ?? 0) > DETAIL_TTL_MS;
  }).slice(0, limit);
  console.log(`  · detail pages: ${due.length} due of ${activeIds.length} active`);

  let parsed = 0;
  let failed = 0;
  await mapPool(due, offline ? 2 : CONCURRENCY, async (id) => {
    try {
      const html = offline
        ? readOffline(`${id}.html`)
        : await fetchText(`${SITE}/cve/${id}`);
      if (!html) throw new Error('no source HTML');
      const body = parseCvePage(html, id);
      if (!body) throw new Error('no decision object');
      // Keep the original mirror stamp when the upstream decision is unchanged.
      const prev = existing.get(id);
      const stable = { ...body };
      if (prev) {
        const { mirroredAt: _p, fetchedAt: _f, ...prevRest } = prev;
        const { mirroredAt: _n, fetchedAt: _n2, ...nextRest } = stable;
        if (JSON.stringify(prevRest) === JSON.stringify(nextRest)) {
          stable.mirroredAt = prev.mirroredAt ?? prev.fetchedAt ?? new Date().toISOString();
        } else {
          stable.mirroredAt = new Date().toISOString();
        }
      } else {
        stable.mirroredAt = new Date().toISOString();
      }
      writeJsonIfChanged(bodyPath(id), stable);
      existing.set(id, stable);
      parsed++;
    } catch (e) {
      failed++;
      if (failed <= 5) console.warn(`  ! detail ${id}: ${e.message}`);
    }
  });

  // Bodies whose detail page could not be parsed keep the previous snapshot;
  // only ids with a parsed decision are advertised in the slim index.
  const bodies = activeIds.map((id) => existing.get(id)).filter(Boolean);
  if (!bodies.length) throw new Error('no CVE decision objects parsed');

  // Every active hub CVE is listed now; decision bodies are filled in on
  // subsequent ticks when the 12h TTL expires (or a cold-start cap allows).
  const rows = activeIds.map((id) => slimRow(id, existing.get(id) ?? null, allHubRows, hubsFor, briefByCve));
  rows.sort((a, b) => (b.mentions ?? 0) - (a.mentions ?? 0));

  writeJsonIfChanged(join(OUT, 'index.json'), {
    generatedAt: new Date().toISOString(),
    source: 'VulnSocial',
    sourceUrl: SITE,
    note: 'Factual triage metadata parsed from public server-rendered pages. No upstream code, CSS, images or article bodies vendored. Content signals: ai-train=no, search=yes, ai-input=yes. Every record deep-links upstream.',
    counts: {
      cves: rows.length,
      bodies: bodies.length,
      withPlainEnglish: bodies.filter((b) => b.plainEnglish).length,
      catalog: catalog.length,
      briefs: (directories.briefs ?? []).length,
      vendors: (directories.vendors ?? []).length,
      industries: (directories.industries ?? []).length,
    },
    hubs: Object.fromEntries(HUBS.map((h) => [h.key, { label: h.key, path: h.path, count: (hubRows[h.key] ?? []).length }])),
    cves: rows,
  });

  writeJsonIfChanged(join(OUT, 'hubs.json'), {
    generatedAt: new Date().toISOString(),
    sourceUrl: SITE,
    note: 'Full public radar rows per hub, parsed from server-rendered RSC payloads.',
    ...Object.fromEntries(HUBS.map((h) => [h.key, hubRows[h.key] ?? []])),
  });

  // 52k rows: compact serialization keeps the asset ~1 MB instead of ~4 MB
  // (same data, same change guard — only whitespace differs).
  writeCompactJsonIfChanged(join(OUT, 'catalog.json'), {
    generatedAt: new Date().toISOString(),
    sourceUrl: `${SITE}/sitemap.xml`,
    note: 'Public CVE permalinks from the upstream sitemap. Catalog-only ids have no mirrored decision body.',
    count: catalog.length,
    cves: catalog,
  });

  for (const [key, rows] of Object.entries(directories)) {
    writeJsonIfChanged(join(OUT, `${key}.json`), {
      generatedAt: new Date().toISOString(),
      sourceUrl: `${SITE}${DIRECTORIES.find((d) => d.key === key).path}`,
      note: 'Public metadata + upstream links only; no article bodies vendored.',
      count: rows.length,
      rows,
    });
  }

  const dirNames = new Set(readdirSync(join(OUT, 'cves')));
  console.log(`  ✓ VulnSocial: ${rows.length} decisions (${parsed} fetched, ${failed} failed), ${catalog.length} catalog ids → ${OUT} (${dirNames.size} bodies on disk)\n`);
}

const invoked = process.argv[1] && pathToFileURL(process.argv[1]).href === pathToFileURL(fileURLToPath(import.meta.url)).href;
if (invoked) main().catch((e) => { console.error(`vulnsocial sync failed: ${e.message}`); process.exit(1); });
