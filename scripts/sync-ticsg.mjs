#!/usr/bin/env node
/**
 * Mirror tic.sg's public TLP:CLEAR advisory catalog into site data.
 *
 * tic.sg is a static site with two documented machine-readable surfaces:
 *   /api/v1/catalog.json — 58 advisories with CVSS / EPSS / KEV / SSVC and
 *                          multi-SIEM detection-pack metadata
 *   /rss.xml             — RSS 2.0 feed of the newest advisory publications
 * Both are read-only and public. We store only factual metadata and deep-link
 * every advisory upstream; no detection-rule bodies, detection-pack archives or
 * IOC rows are vendored (the IOC CSV is deliberately NOT fetched here).
 *
 * The two surfaces are fetched and parsed in isolation: a broken RSS response
 * cannot discard a good catalog and vice versa. Each fetch is time-boxed and
 * the merged output is capped.
 *
 * Output: public/data/ticsg/index.json
 * Run:    node scripts/sync-ticsg.mjs
 */
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { writeJsonIfChanged } from './lib/write-if-changed.mjs';
import { feedMeta, SYNC_UA } from './lib/feed-registry.mjs';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const FEED = feedMeta('ticsg');
const OUT = join(ROOT, 'public', 'data', FEED.dataDir, 'index.json');
const SITE = FEED.site;
const CATALOG_URL = `${SITE}/api/v1/catalog.json`;
const RSS_URL = `${SITE}/rss.xml`;
const UA = SYNC_UA;

const MAX_ITEMS = FEED.maxItems;
const SLUG_RE = /^[a-z0-9][a-z0-9_-]{2,120}$/i;

function decodeEntities(s) {
  return String(s ?? '')
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(parseInt(d, 10)))
    .replace(/&(amp|lt|gt|quot|apos|nbsp|#39|#43);/gi, (m) => ({
      '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&apos;': "'",
      '&nbsp;': ' ', '&#39;': "'", '&#43;': '+',
    })[m.toLowerCase()] ?? m);
}

const clean = (s) => decodeEntities(String(s ?? '').replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1').replace(/<[^>]*>/g, '')).replace(/\s+/g, ' ').trim();

/** Slim, stable projection of one upstream advisory. Pure — offline tested. */
export function parseAdvisory(a) {
  if (!a || !SLUG_RE.test(String(a.slug ?? '')) || !clean(a.title)) return null;
  const cves = (Array.isArray(a.cves) ? a.cves : [])
    .map((c) => ({
      cve: String(c?.cve ?? '').toUpperCase(),
      tier: String(c?.tier ?? ''),
      kev: Boolean(c?.kev),
      epss: Number.isFinite(Number(c?.epss)) ? Number(c.epss) : null,
      cvss: Number.isFinite(Number(c?.cvss_score)) ? Number(c.cvss_score) : null,
      severity: String(c?.cvss_severity ?? ''),
    }))
    .filter((c) => /^CVE-\d{4}-\d{4,7}$/.test(c.cve));
  return {
    slug: a.slug,
    title: clean(a.title),
    summary: clean(a.summary).slice(0, 1200),
    type: String(a.type ?? ''),
    tier: String(a.tier ?? ''),
    domain: String(a.domain ?? ''),
    version: String(a.version ?? ''),
    published: a.published_at ?? a.evaluated_date ?? null,
    evaluatedDate: a.evaluated_date ?? null,
    cveIds: (Array.isArray(a.cve_ids) ? a.cve_ids : []).map((x) => String(x).toUpperCase()),
    hasKev: Boolean(a.has_kev),
    maxCvss: Number.isFinite(Number(a.max_cvss)) ? Number(a.max_cvss) : null,
    maxEpss: Number.isFinite(Number(a.max_epss)) ? Number(a.max_epss) : null,
    platforms: (Array.isArray(a.platforms) ? a.platforms : []).map(String),
    techniques: (Array.isArray(a.attack_techniques) ? a.attack_techniques : [])
      .map((t) => String(t?.technique_id ?? '')).filter(Boolean),
    validation: String(a.validation_status ?? ''),
    url: `${SITE}/advisories/${a.slug}/`,
    cves,
    rss: null,
  };
}

/** Pure catalog reader. Validates shape, dedupes by slug and caps the list. */
export function parseCatalog(raw) {
  if (!raw || typeof raw !== 'object' || !Array.isArray(raw.advisories)) return [];
  const out = [];
  const seen = new Set();
  for (const a of raw.advisories) {
    const item = parseAdvisory(a);
    if (!item || seen.has(item.slug)) continue;
    seen.add(item.slug);
    out.push(item);
    if (out.length >= MAX_ITEMS) break;
  }
  return out.sort((a, b) => String(b.published ?? '').localeCompare(String(a.published ?? '')));
}

const rssTag = (body, name) => {
  const m = new RegExp(`<${name}\\b[^>]*>([\\s\\S]*?)<\\/${name}>`, 'i').exec(body);
  return m ? clean(m[1]) : '';
};

/** Pure RSS 2.0 reader — newest advisory posts from /rss.xml. */
export function parseRss(xml) {
  if (typeof xml !== 'string') return [];
  const out = [];
  const seen = new Set();
  for (const m of xml.matchAll(/<item\b[^>]*>([\s\S]*?)<\/item>/gi)) {
    const body = m[1];
    const link = rssTag(body, 'link');
    const slug = (link.match(/\/advisories\/([^/]+)\/?/) ?? [])[1] ?? '';
    const title = rssTag(body, 'title');
    if (!SLUG_RE.test(slug) || !title || seen.has(slug)) continue;
    seen.add(slug);
    out.push({
      slug,
      title,
      link,
      guid: rssTag(body, 'guid') || link,
      published: rssTag(body, 'pubDate') || null,
      description: rssTag(body, 'description').slice(0, 1200),
    });
    if (out.length >= MAX_ITEMS) break;
  }
  return out;
}

/** Merge catalog + RSS by slug, compute stats, bound the output. Pure. */
export function buildDataset(advisories, feed, now = new Date().toISOString()) {
  const bySlug = new Map();
  for (const a of advisories) bySlug.set(a.slug, { ...a, cves: [...a.cves], platforms: [...a.platforms], techniques: [...a.techniques] });
  const feedBySlug = new Map(feed.map((f) => [f.slug, f]));
  for (const [slug, f] of feedBySlug) {
    const a = bySlug.get(slug);
    if (a) {
      a.rss = { description: f.description, published: f.published, url: f.link };
    } else {
      // RSS-only post (e.g. a campaign advisory) — keep it, but never invent
      // scores or KEV flags that the catalog did not supply.
      bySlug.set(slug, {
        slug, title: f.title, summary: f.description, type: 'rss-only', tier: '', domain: '',
        version: '', published: f.published, evaluatedDate: null, cveIds: [], hasKev: false,
        maxCvss: null, maxEpss: null, platforms: [], techniques: [], validation: '',
        url: f.link, cves: [],
        rss: { description: f.description, published: f.published, url: f.link },
      });
    }
  }
  const items = [...bySlug.values()].slice(0, MAX_ITEMS);
  const byTier = {};
  const byDomain = {};
  const byPlatform = {};
  let kev = 0;
  for (const a of items) {
    if (a.tier) byTier[a.tier] = (byTier[a.tier] ?? 0) + 1;
    if (a.domain) byDomain[a.domain] = (byDomain[a.domain] ?? 0) + 1;
    for (const p of a.platforms) byPlatform[p] = (byPlatform[p] ?? 0) + 1;
    if (a.hasKev) kev += 1;
  }
  return {
    generatedAt: now,
    upstream: {
      site: SITE,
      catalog: CATALOG_URL,
      feed: RSS_URL,
      attribution:
        'Metadata from tic.sg public TLP:CLEAR catalog and RSS feed. Tier, CVSS, EPSS and KEV flags are upstream values; exposure is an upstream architectural estimate, not local topology. No detection-pack content, rules or IOC rows are vendored — advisories deep-link upstream.',
    },
    stats: { advisories: items.length, rssItems: feed.length, kev, byTier, byDomain, byPlatform },
    count: items.length,
    items,
  };
}

async function fetchText(url, accept, attempts = 2) {
  let last;
  for (let i = 0; i < attempts; i++) {
    try {
      const res = await fetch(url, {
        headers: { 'user-agent': UA, accept },
        signal: AbortSignal.timeout(25_000),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return await res.text();
    } catch (e) {
      last = e;
    }
  }
  throw new Error(`${url}: ${last?.message ?? 'fetch failed'}`);
}

async function main() {
  console.log('  fetching tic.sg catalog + RSS');
  let advisories = [];
  let feed = [];
  try {
    const raw = JSON.parse(await fetchText(CATALOG_URL, 'application/json'));
    advisories = parseCatalog(raw);
    console.log(`    catalog: ${advisories.length} advisories`);
  } catch (e) {
    console.error(`    catalog: ${e.message}`);
  }
  try {
    feed = parseRss(await fetchText(RSS_URL, 'application/rss+xml, application/xml, text/xml'));
    console.log(`    rss: ${feed.length} items`);
  } catch (e) {
    console.error(`    rss: ${e.message}`);
  }
  const payload = buildDataset(advisories, feed);
  if (!payload.count) throw new Error('all tic.sg sources failed — refusing to write an empty mirror');
  writeJsonIfChanged(OUT, payload);
  console.log(`  ✓ ${payload.count} advisories → ${OUT}\n`);
}

const invoked = process.argv[1] && pathToFileURL(process.argv[1]).href === pathToFileURL(fileURLToPath(import.meta.url)).href;
if (invoked) main().catch((e) => { console.error(`tic.sg sync failed: ${e.message}`); process.exit(1); });
