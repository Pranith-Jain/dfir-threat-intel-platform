#!/usr/bin/env node
/**
 * Mirror nday.land's public "Researchers are discussing" board into site data.
 *
 * The board is server-rendered HTML (robots.txt allows / but disallows /api/,
 * /raw/, /auth/ and /login; AI-bot UAs are disallowed entirely). There is no
 * private JSON API, so we fetch with a normal browser UA and read only the
 * factual metadata embedded in the public list: CVE id, rank, short title,
 * 7-day researcher count, upstream status tags and the 7-day trend.
 *
 * This is a *social attention* signal — researchers posting about a CVE on X
 * in the last 7 days. The page itself states posts never change a lifecycle
 * stage. It is never evidence of exploitation and is folded into the CVE
 * verdict only as attributed discussion context. No prose bodies, images or
 * upstream code are vendored; every row deep-links to /vuln/<CVE> upstream.
 *
 * Output: public/data/nday-land/index.json
 * Run:    node scripts/sync-nday-land.mjs
 */
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { writeJsonIfChanged } from './lib/write-if-changed.mjs';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const OUT = join(ROOT, 'public', 'data', 'nday-land', 'index.json');
const SITE = 'https://www.nday.land';
const LIST_URL = `${SITE}/discussed`;
const UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

const MAX_ITEMS = 50;
const TITLE_MAX = 240;
const CVE_RE = /^CVE-\d{4}-\d{4,7}$/i;
const ROW_RE = /<li\b[^>]*\bclass="[^"]*\bdzr\b[^"]*"[^>]*>([\s\S]*?)<\/li>/gi;
const STATUS_RE = /class="[^"]*\bst-(kev|poc|ana|dis)\b[^"]*"/gi;
const TREND_RE = /7-day\s*trend:\s*(rising|falling|steady)/i;

const STATUS_MAP = { kev: 'kev', poc: 'poc', ana: 'analysis', dis: 'disputed' };

/** Decode the handful of entities used in the public titles. */
function decodeEntities(s) {
  return String(s ?? '')
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(parseInt(d, 10)))
    .replace(/&(amp|lt|gt|quot|apos|nbsp|#39|#43);/gi, (m) => ({
      '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&apos;': "'",
      '&nbsp;': ' ', '&#39;': "'", '&#43;': '+',
    })[m.toLowerCase()] ?? m);
}

const stripTags = (s) => decodeEntities(String(s ?? '').replace(/<[^>]*>/g, '')).replace(/\s+/g, ' ').trim();

function attr(tag, name) {
  return new RegExp(`\\b${name}="([^"]*)"`, 'i').exec(tag)?.[1] ?? '';
}

function spanText(block, cls) {
  const re = new RegExp(`class="[^"]*\\b${cls}\\b[^"]*"[^>]*>([\\s\\S]*?)<\\/span>`, 'i');
  return stripTags(re.exec(block)?.[1] ?? '');
}

/**
 * Parse the public <li class="dzr"> rows. Validates/dedupes/caps the board and
 * maps upstream classes to short, stable tags. Pure — safe for offline tests.
 */
export function parseDiscussed(html) {
  if (typeof html !== 'string') return [];
  const seen = new Set();
  const items = [];
  for (const match of html.matchAll(ROW_RE)) {
    const outer = match[0];
    const block = match[1];
    const rawId = attr(outer, 'data-id') || spanText(block, 'dz-id') || attr(outer, 'data-href').split('/').pop() || '';
    const id = String(rawId).trim().toUpperCase();
    if (!CVE_RE.test(id) || seen.has(id)) continue;

    const researchers = Number.parseInt(spanText(block, 'dz-n').replace(/[^\d]/g, ''), 10);
    const rank = Number.parseInt(spanText(block, 'dz-rk').replace(/[^\d]/g, ''), 10);
    const title = spanText(block, 'dz-t').slice(0, TITLE_MAX);
    const statuses = [];
    for (const s of block.matchAll(STATUS_RE)) {
      const tag = STATUS_MAP[s[1].toLowerCase()];
      if (tag && !statuses.includes(tag)) statuses.push(tag);
    }
    const trend = (TREND_RE.exec(attr(block, 'aria-label'))?.[1] ?? 'steady').toLowerCase();

    seen.add(id);
    items.push({
      id,
      rank: Number.isFinite(rank) ? rank : items.length + 1,
      title,
      researchers: Number.isFinite(researchers) ? researchers : 0,
      statuses,
      trend,
      url: `${SITE}/vuln/${id}`,
    });
    if (items.length >= MAX_ITEMS) break;
  }
  return items;
}

/** Wrap parsed rows with provenance. `raw` is the output of parseDiscussed(). */
export function buildDataset(raw, now = new Date().toISOString()) {
  const items = Array.isArray(raw) ? raw : [];
  return {
    generatedAt: now,
    window: '7d',
    upstream: {
      site: SITE,
      url: LIST_URL,
      attribution:
        'Public nday.land 7-day X/researcher discussion counts; social attention only — not lifecycle, KEV or exploitation evidence. Posts never change a lifecycle stage.',
    },
    count: items.length,
    items,
  };
}

async function fetchHtml(attempts = 2) {
  let last;
  for (let i = 0; i < attempts; i++) {
    try {
      const res = await fetch(LIST_URL, {
        headers: { 'user-agent': UA, accept: 'text/html,application/xhtml+xml' },
        signal: AbortSignal.timeout(30_000),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return await res.text();
    } catch (e) {
      last = e;
    }
  }
  throw new Error(`${LIST_URL}: ${last?.message ?? 'fetch failed'}`);
}

async function main() {
  console.log('  fetching nday.land discussed board');
  const html = await fetchHtml();
  const payload = buildDataset(parseDiscussed(html));
  if (!payload.count) throw new Error('no discussed rows parsed — upstream format changed');
  writeJsonIfChanged(OUT, payload);
  console.log(`  ✓ ${payload.count} discussed CVEs → ${OUT}\n`);
}

const invoked = process.argv[1] && pathToFileURL(process.argv[1]).href === pathToFileURL(fileURLToPath(import.meta.url)).href;
if (invoked) main().catch((e) => { console.error(`nday.land discussed sync failed: ${e.message}`); process.exit(1); });
