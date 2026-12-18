#!/usr/bin/env node
/**
 * Mirror SecureFlow's public article stream into site data.
 *
 * https://secureflow.scope-sentry.top is a client-rendered UmiJS SPA; the two
 * pages (/all, /blog) are empty shells. Its own JS bundle calls a keyless JSON
 * API, which is the real public surface:
 *   GET /api/rss/all/articles?search=&page=&pageSize=
 *     -> { code: 200, total, data: [{ id, title, link, name, category, published }] }
 *
 * We keep only aggregation metadata (title, source, category, publication time,
 * upstream link) plus CVE ids found in the titles. No article bodies, upstream
 * code or CSS are vendored, and the manage/add/delete endpoints are never
 * touched — those would mutate the upstream feed registry.
 *
 * Output: public/data/secureflow/index.json
 * Run:    node scripts/sync-secureflow.mjs
 */
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { writeJsonIfChanged } from './lib/write-if-changed.mjs';
import { feedMeta, SYNC_UA } from './lib/feed-registry.mjs';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const FEED = feedMeta('secureflow');
const OUT = join(ROOT, 'public', 'data', FEED.dataDir, 'index.json');
const SITE = FEED.site;
const API = `${SITE}/api/rss/all/articles`;
const UA = SYNC_UA;

const PAGE_SIZE = Math.min(300, FEED.maxItems);
const MAX_ITEMS = FEED.maxItems;
const TITLE_MAX = 240;
const CVE_RE = /CVE-\d{4}-\d{4,7}/gi;

/**
 * Parse one API response into the shared shape. Validates code/shape, dedupes
 * by upstream id, caps the list and records CVE ids named in titles. Pure —
 * offline tested.
 */
export function parseArticles(payload, now = new Date().toISOString()) {
  if (!payload || payload.code !== 200 || !Array.isArray(payload.data)) return [];
  const out = [];
  const seen = new Set();
  for (const a of payload.data) {
    const id = String(a?.id ?? '').trim();
    const title = String(a?.title ?? '').replace(/\s+/g, ' ').trim();
    const link = String(a?.link ?? '').trim();
    if (!id || !title || !/^https?:\/\//i.test(link) || seen.has(id)) continue;
    seen.add(id);
    out.push({
      id,
      title: title.slice(0, TITLE_MAX),
      link,
      source: String(a?.name ?? '').slice(0, 120),
      category: String(a?.category ?? '').slice(0, 60),
      published: String(a?.published ?? '').slice(0, 40) || null,
      cves: [...new Set(title.match(CVE_RE) ?? [])].map((c) => c.toUpperCase()),
      generatedAt: now,
    });
    if (out.length >= MAX_ITEMS) break;
  }
  return out;
}

/** Wrap parsed rows with counts and provenance. Pure. */
export function buildDataset(items, total, now = new Date().toISOString()) {
  const byCategory = {};
  const bySource = {};
  let withCves = 0;
  for (const i of items) {
    const cat = i.category || 'other';
    byCategory[cat] = (byCategory[cat] ?? 0) + 1;
    if (i.source) bySource[i.source] = (bySource[i.source] ?? 0) + 1;
    if (i.cves.length) withCves += 1;
  }
  return {
    generatedAt: now,
    upstream: {
      site: SITE,
      all: `${SITE}/all`,
      blog: `${SITE}/blog`,
      api: API,
      attribution:
        'Aggregation metadata from SecureFlow public JSON API: upstream article titles, sources, categories and links. CVE ids are extracted from titles only — they are mentions, not verified advisories. Article bodies are not mirrored; every row deep-links upstream.',
    },
    stats: { items: items.length, totalUpstream: total ?? items.length, withCves, byCategory, bySource },
    count: items.length,
    items: items.map(({ generatedAt: _generatedAt, ...rest }) => rest),
  };
}

async function fetchJson(attempts = 2) {
  const url = `${API}?search=&page=1&pageSize=${PAGE_SIZE}`;
  let last;
  for (let i = 0; i < attempts; i++) {
    try {
      const res = await fetch(url, {
        headers: { 'user-agent': UA, accept: 'application/json' },
        signal: AbortSignal.timeout(25_000),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return await res.json();
    } catch (e) {
      last = e;
    }
  }
  throw new Error(`${url}: ${last?.message ?? 'fetch failed'}`);
}

async function main() {
  console.log('  fetching SecureFlow article stream');
  const raw = await fetchJson();
  const items = parseArticles(raw);
  if (!items.length) throw new Error('no SecureFlow articles parsed — upstream shape changed');
  const payload = buildDataset(items, Number(raw.total) || items.length);
  writeJsonIfChanged(OUT, payload);
  console.log(`  ✓ ${payload.count} of ${payload.stats.totalUpstream} articles → ${OUT}\n`);
}

const invoked = process.argv[1] && pathToFileURL(process.argv[1]).href === pathToFileURL(fileURLToPath(import.meta.url)).href;
if (invoked) main().catch((e) => { console.error(`SecureFlow sync failed: ${e.message}`); process.exit(1); });
