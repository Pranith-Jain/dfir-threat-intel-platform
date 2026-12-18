#!/usr/bin/env node
/**
 * Mirror Cantina Intel's public advisory Atom feeds into site data.
 *
 * https://intel.cantina.security/agents.md documents seven keyless Atom feeds
 * (50 newest changes each) and explicitly invites syndication. This script
 * reads only the metadata published in those feeds — GHSA/CVE id, repository,
 * severity, status (maintainer-published / reviewed / exploited / malware /
 * withdrawn), timestamp, change id and the advisory deep link. No advisory
 * prose, lockfile contents or upstream code are vendored; every item links back
 * to its advisory on intel.cantina.security.
 *
 * The feeds overlap heavily (all vs early vs one ecosystem), so items are
 * deduplicated by advisory id and the feed/ecosystem memberships are merged.
 * Each upstream is fetched and parsed in isolation: one dead feed cannot discard
 * the others, and an empty result fails loudly instead of silently shipping a
 * stale mirror.
 *
 * Output: public/data/cantina/index.json
 * Run:    node scripts/sync-cantina.mjs
 */
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { writeJsonIfChanged } from './lib/write-if-changed.mjs';
import { feedMeta, SYNC_UA } from './lib/feed-registry.mjs';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const FEED = feedMeta('cantina');
const OUT = join(ROOT, 'public', 'data', FEED.dataDir, 'index.json');
const SITE = FEED.site;
const PRODUCT = 'https://www.cantina.security/vulnerability-intelligence';
const UA = SYNC_UA;

const FEEDS = [
  { id: 'all', label: 'All changes', url: `${SITE}/feeds/all.atom`, ecosystem: null },
  { id: 'early', label: 'Early warning', url: `${SITE}/feeds/early.atom`, ecosystem: null },
  { id: 'npm', label: 'npm', url: `${SITE}/feeds/npm.atom`, ecosystem: 'npm' },
  { id: 'pypi', label: 'PyPI', url: `${SITE}/feeds/pypi.atom`, ecosystem: 'pip' },
  { id: 'maven', label: 'Maven', url: `${SITE}/feeds/maven.atom`, ecosystem: 'maven' },
  { id: 'exploited', label: 'Actively exploited', url: `${SITE}/feeds/exploited.atom`, ecosystem: null },
  { id: 'malware', label: 'Malicious packages', url: `${SITE}/feeds/malware.atom`, ecosystem: null },
];

const MAX_PER_FEED = 50;
const MAX_ITEMS = FEED.maxItems;
const TITLE_MAX = 240;
const ADVISORY_RE = /\b(GHSA-[a-z0-9-]+|CVE-\d{4}-\d{4,7})\b/i;
const SEVERITY_RE = /\b(critical|high|medium|low)\b/i;
const STATUS_RE = /,\s*([a-z][a-z-]+)\s*$/i;
const CHANGE_RE = /change[:#](\d+)/i;
const VALID_STATUSES = new Set(['maintainer-published', 'reviewed', 'exploited', 'malware', 'withdrawn']);

/** Decode the entities the Atom entries use (titles are plain text, not HTML). */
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

/** Read one tag (with arbitrary attributes) from an Atom <entry> body. */
function tag(body, name) {
  const m = new RegExp(`<${name}\\b[^>]*>([\\s\\S]*?)<\\/${name}>`, 'i').exec(body);
  return m ? clean(m[1]) : '';
}

/**
 * Split an upstream title such as:
 *   "GHSA-x2cc-vq3q-2h3f github.com/lxc/incus: medium, maintainer-published"
 * into advisory id, repository list, severity and status. Pure — offline tested.
 */
export function parseAdvisoryTitle(title) {
  const text = clean(title);
  const advisory = ADVISORY_RE.exec(text);
  if (!advisory) return null;
  const severity = SEVERITY_RE.exec(text)?.[1]?.toLowerCase() ?? null;
  const statusRaw = STATUS_RE.exec(text)?.[1]?.toLowerCase() ?? null;
  const status = statusRaw && VALID_STATUSES.has(statusRaw) ? statusRaw : 'unknown';
  const repository = text
    .slice(advisory.index + advisory[0].length)
    .split(':')[0]
    .replace(/,\s*$/, '')
    .trim()
    .slice(0, TITLE_MAX);
  return {
    id: advisory[0].toUpperCase(),
    repository,
    severity,
    status,
    cves: [...new Set(text.match(/CVE-\d{4}-\d{4,7}/gi) ?? [])].map((c) => c.toUpperCase()),
  };
}

/**
 * Parse a Cantina Atom feed into flat advisory rows. Validates the advisory id,
 * degrades gracefully on malformed entries and caps the feed at 50 rows.
 * Pure — safe for offline tests.
 */
export function parseAtomFeed(xml, opts = {}) {
  if (typeof xml !== 'string') return [];
  const feedId = opts.feedId ?? 'unknown';
  const ecosystem = opts.ecosystem ?? null;
  const out = [];
  const seen = new Set();
  for (const match of xml.matchAll(/<entry\b[^>]*>([\s\S]*?)<\/entry>/gi)) {
    const body = match[1];
    const title = tag(body, 'title');
    const meta = parseAdvisoryTitle(title);
    if (!meta || seen.has(meta.id)) continue;
    const changeMatch = CHANGE_RE.exec(tag(body, 'id'));
    const link = /<link\b[^>]*href="([^"]+)"/i.exec(body)?.[1] ?? '';
    if (!link) continue;
    seen.add(meta.id);
    out.push({
      ...meta,
      title: title.slice(0, TITLE_MAX),
      change: changeMatch ? Number.parseInt(changeMatch[1], 10) : null,
      published: tag(body, 'updated') || tag(body, 'published') || null,
      summary: tag(body, 'summary').slice(0, 500),
      url: clean(link),
      category: /<category\b[^>]*term="([^"]+)"/i.exec(body)?.[1] ?? null,
      feeds: [feedId],
      ecosystems: ecosystem ? [ecosystem] : [],
    });
    if (out.length >= MAX_PER_FEED) break;
  }
  return out;
}

/** Merge rows from the seven overlapping feeds, newest first, bounded. */
export function buildDataset(feeds, rows, now = new Date().toISOString()) {
  const byId = new Map();
  for (const row of rows) {
    const prior = byId.get(row.id);
    if (prior) {
      prior.feeds = [...new Set([...prior.feeds, ...row.feeds])];
      prior.ecosystems = [...new Set([...prior.ecosystems, ...row.ecosystems])];
      // Prefer the earliest timestamp seen for a first-publication date.
      if (prior.published && row.published && row.published < prior.published) prior.published = row.published;
      if (prior.change === null) prior.change = row.change;
      continue;
    }
    byId.set(row.id, { ...row, feeds: [...row.feeds], ecosystems: [...row.ecosystems] });
  }
  const items = [...byId.values()]
    .sort((a, b) =>
      String(b.published ?? '').localeCompare(String(a.published ?? '')) ||
      (b.change ?? 0) - (a.change ?? 0)
    )
    .slice(0, MAX_ITEMS);

  const bySeverity = {};
  const byStatus = {};
  const byFeed = {};
  const byEcosystem = {};
  for (const item of items) {
    const sev = item.severity ?? 'unknown';
    bySeverity[sev] = (bySeverity[sev] ?? 0) + 1;
    byStatus[item.status] = (byStatus[item.status] ?? 0) + 1;
    for (const f of item.feeds) byFeed[f] = (byFeed[f] ?? 0) + 1;
    for (const e of item.ecosystems) byEcosystem[e] = (byEcosystem[e] ?? 0) + 1;
  }

  return {
    generatedAt: now,
    upstream: {
      site: SITE,
      product: PRODUCT,
      docs: `${SITE}/agents.md`,
      attribution:
        'Metadata from Cantina Intel public Atom feeds: maintainer-published advisories before GitHub review. Severity and status are upstream values; "maintainer-published" is not a GitHub-reviewed verdict. No advisory text is vendored — every row deep-links upstream.',
    },
    feeds: feeds.map((f) => ({ id: f.id, label: f.label, url: f.url, count: f.count, ok: f.ok })),
    stats: { items: items.length, bySeverity, byStatus, byFeed, byEcosystem },
    count: items.length,
    items,
  };
}

async function fetchAtom(url, attempts = 2) {
  let last;
  for (let i = 0; i < attempts; i++) {
    try {
      const res = await fetch(url, {
        headers: { 'user-agent': UA, accept: 'application/atom+xml, application/xml, text/xml' },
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
  console.log('  fetching Cantina Intel Atom feeds');
  const feedResults = [];
  const rows = [];
  for (const feed of FEEDS) {
    try {
      const parsed = parseAtomFeed(await fetchAtom(feed.url), { feedId: feed.id, ecosystem: feed.ecosystem });
      if (!parsed.length) throw new Error('no entries parsed — upstream format changed');
      feedResults.push({ ...feed, count: parsed.length, ok: true });
      rows.push(...parsed);
      console.log(`    ${feed.id}: ${parsed.length} entries`);
    } catch (e) {
      feedResults.push({ ...feed, count: 0, ok: false });
      console.error(`    ${feed.id}: ${e.message}`);
    }
  }
  const payload = buildDataset(feedResults, rows);
  if (!payload.count) throw new Error('all Cantina feeds failed — refusing to write an empty mirror');
  writeJsonIfChanged(OUT, payload);
  console.log(`  ✓ ${payload.count} advisories from ${feedResults.filter((f) => f.ok).length}/${FEEDS.length} feeds → ${OUT}\n`);
}

const invoked = process.argv[1] && pathToFileURL(process.argv[1]).href === pathToFileURL(fileURLToPath(import.meta.url)).href;
if (invoked) main().catch((e) => { console.error(`Cantina Intel sync failed: ${e.message}`); process.exit(1); });
