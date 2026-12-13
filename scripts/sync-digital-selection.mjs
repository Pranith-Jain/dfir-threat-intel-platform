#!/usr/bin/env node
/**
 * Mirror Digital Selection (https://digitalselection.io) into
 * public/data/digital-selection/ — a slim index + entry buckets + workflows.
 *
 * REA browser capture (ev_1d2849cf5691d2d07f85618ce38b9f3fe74cf9cfb9aad8f9f3fe74cf9)
 * confirmed the site is static GitHub Pages: the only data requests are the
 * page itself and `data/tools.js` (`const TOOLS = [...]`). Workflows, category
 * icons, "also listed in" catalogs and the prose sections live in the inline
 * script / HTML. There is no private API and no key.
 *
 * Licence: the catalog content is CC BY 4.0 ("Digital Selection, curated by
 * Dina Sadek"), so full metadata + original notes are mirrored with credit.
 * No upstream code, CSS, fonts or images are vendored; every entry deep-links
 * its own provider, and the UI credits the source.
 *
 * Output:
 *   public/data/digital-selection/index.json          meta, facets, workflows, prose
 *   public/data/digital-selection/entries/index.json  slim rows for all ~3.7k entries
 *   public/data/digital-selection/entries/buckets/bNN.json  full bodies (djb2 % 24)
 *
 * Run:  node scripts/sync-digital-selection.mjs
 *       node scripts/sync-digital-selection.mjs --source /path/to/offline/dir
 *       (offline dir needs index.html and tools.js)
 */
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { writeCompactJsonIfChanged, writeJsonIfChanged } from './lib/write-if-changed.mjs';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const OUT = join(ROOT, 'public', 'data', 'digital-selection');
const BASE = 'https://digitalselection.io/';
const UA = 'pranithjain-digital-selection-mirror/1.0 (+https://pranithjain.qzz.io)';
const BUCKETS = 24;

export const META = {
  source: 'Digital Selection',
  sourceUrl: BASE,
  license: 'CC BY 4.0 — Digital Selection, curated by Dina Sadek',
  curator: 'Dina Sadek',
  repo: 'dinamsadek/digital-selection',
};

/* Upstream's inline MODE_META / SECTION strings, kept in sync with the source. */
const MODES = {
  tool: { label: 'Tools', eyebrow: null, title: null, lede: null },
  gh: {
    label: 'GitHub resources',
    eyebrow: 'Code you run yourself',
    title: 'GitHub Resources',
    lede: "Open-source projects hosted on GitHub: scrapers, recon scripts, analyzers and libraries. Check each repository's license, last update and issues before relying on it.",
  },
  dir: {
    label: 'Frameworks & toolkits',
    eyebrow: 'Not tools per se',
    title: 'Frameworks & Toolkits',
    lede: 'Analytical frameworks, standards, formats and investigation toolkits: references that shape how you work rather than tools you run.',
  },
  records: {
    label: 'Public resources & records',
    eyebrow: 'Not tools per se',
    title: 'Public Resources & Records',
    lede: 'Official and public resources: government data, courts, company registries, property and local records. Select a country, or a US state, on the map to filter the list.',
  },
};

const PAID = new Set(['Paid', 'Enterprise', 'Restricted']);

export function splitList(value, pattern = /[;,/]/) {
  return String(value ?? '')
    .split(pattern)
    .map((x) => x.trim())
    .filter(Boolean);
}

export function costGroup(cost, hasLav = false) {
  const c = String(cost ?? '');
  if (PAID.has(c) || hasLav) return 'paid';
  if (/^Freemium/.test(c)) return 'freemium';
  if (/^open[- ]source$/i.test(c)) return 'open';
  if (!c || /^Unverified/.test(c)) return 'unv';
  return 'free';
}

export function bucketForId(id) {
  let h = 5381;
  for (let i = 0; i < id.length; i++) h = ((h << 5) + h + id.charCodeAt(i)) | 0;
  return `b${String(Math.abs(h) % BUCKETS).padStart(2, '0')}`;
}

/** Parse `const NAME = <json>;` from a JS source without eval. */
export function parseConst(source, name) {
  const m = source.match(new RegExp(`\\bconst\\s+${name}\\s*=\\s*([\\s\\S]*?);\\s*(?=\\n\\s*(?:const|let|var|function|/\\*|//)|$)`));
  if (!m) throw new Error(`Could not find const ${name}`);
  return JSON.parse(m[1]);
}

/** `const ALSO = {'Name':'url', …}` uses JS single quotes, so parse the
 *  simple string→string object directly — never eval upstream script text. */
export function parseJsStringObject(source, name) {
  const m = source.match(new RegExp(`\\bconst\\s+${name}\\s*=\\s*(\\{[\\s\\S]*?\\})\\s*;`));
  if (!m) throw new Error(`Could not find const ${name}`);
  const out = {};
  for (const pair of m[1].matchAll(/'([^'\\]*)'\s*:\s*'([^'\\]*)'/g)) out[pair[1]] = pair[2];
  if (!Object.keys(out).length) throw new Error(`Empty object for ${name}`);
  return out;
}

/** Minimal HTML → text for the static prose sections (no dependency). */
function stripTags(html) {
  return html
    .replace(/<[^>]*>/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&nbsp;/g, ' ')
    .replace(/&#39;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/\s+/g, ' ')
    .trim();
}

/** Walk the h3 blocks of a static <section id="v-…"> into a faithful structure. */
export function parseProseSection(html, id) {
  const s = html.match(new RegExp(`<section id="v-${id}"[\\s\\S]*?</section>`));
  if (!s) return { title: '', intro: '', blocks: [] };
  const body = s[0];
  const parts = body.split(/<h3[^>]*>/).slice(1);
  const title = stripTags((body.match(/<h2[^>]*>([\s\S]*?)<\/h2>/) || [])[1] || '');
  const intro = stripTags((body.match(/<p[^>]*class="lede"[^>]*>([\s\S]*?)<\/p>/) || [])[1] || '');
  const blocks = parts.map((raw) => {
    const end = raw.indexOf('</section>');
    const chunk = end >= 0 ? raw.slice(0, end) : raw;
    const heading = stripTags(chunk.split(/<\/h3>/)[0]);
    const rest = chunk.split(/<\/h3>/).slice(1).join('');
    const paragraphs = [...rest.matchAll(/<p[^>]*>([\s\S]*?)<\/p>/g)].map((m) => stripTags(m[1])).filter(Boolean);
    const bullets = [...rest.matchAll(/<li[^>]*>([\s\S]*?)<\/li>/g)].map((m) => stripTags(m[1])).filter(Boolean);
    const rows = [...rest.matchAll(/<tr>\s*<th[^>]*>([\s\S]*?)<\/th>\s*<td[^>]*>([\s\S]*?)<\/td>\s*<\/tr>/g)].map((m) => ({
      term: stripTags(m[1]),
      text: stripTags(m[2]),
      url: (m[1].match(/href="([^"]+)"/) || [])[1] || null,
    }));
    const chipSpans = [...rest.matchAll(/<span class="chip[^"]*"[^>]*>([\s\S]*?)<\/span>\s*<span>([\s\S]*?)<\/span>/g)];
    const legend = chipSpans.map((m) => ({ term: stripTags(m[1]), text: stripTags(m[2]) }));
    return { heading, paragraphs, bullets, rows, legend };
  });
  return { title, intro, blocks };
}

function normalize(raw) {
  const categories = splitList(raw.cat, /;/);
  const subcategories = splitList(raw.sub, /;/);
  const platforms = splitList(raw.plat);
  return {
    id: raw.id,
    name: raw.n,
    url: raw.l,
    section: raw.kind,
    categories,
    category: categories[0] || '',
    subcategory: subcategories[0] || null,
    subcategories,
    cost: raw.c || null,
    costGroup: costGroup(raw.c, Boolean(raw.lav)),
    costDetail: raw.cd || null,
    platforms,
    multiPlatform: Boolean(raw.multi),
    platformFlags: raw.pf || [],
    license: raw.lic || null,
    citing: raw.cit || null,
    usage: raw.use || null,
    lastChecked: raw.lc || null,
    also: raw.also || [],
    files: raw.files || null,
    location: raw.loc || null,
    region: raw.region || null,
    languages: splitList(raw.lang, /;/),
    owner: raw.o || null,
    country: raw.country || null,
    state: raw.state || null,
    city: raw.city || null,
    countryOfOrigin: raw.co || null,
    activeSince: raw.y || null,
    accountRequired: raw.acct || null,
    whatItDoes: raw.w || null,
    notes: raw.notes || null,
  };
}

function slim(e) {
  return {
    id: e.id,
    name: e.name,
    url: e.url,
    section: e.section,
    category: e.category,
    subcategory: e.subcategory,
    cost: e.cost,
    costGroup: e.costGroup,
    platforms: e.platforms,
    country: e.country,
    state: e.state,
    bucket: bucketForId(e.id),
  };
}

function countBy(rows, key) {
  const out = {};
  for (const row of rows) out[row[key]] = (out[row[key]] || 0) + 1;
  return Object.fromEntries(Object.entries(out).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])));
}

/** Faithful port of upstream `bulletTools`: name/subcategory regex, optional
 *  category gate and a (currently unused upstream) description regex. */
function workflowMatches(entries, bullet) {
  const cats = bullet.cats || [];
  let rx;
  let drx;
  try {
    rx = new RegExp(bullet.rx, 'i');
    drx = bullet.drx ? new RegExp(bullet.drx, 'i') : null;
  } catch {
    return [];
  }
  return entries
    .filter(
      (e) =>
        e.section !== 'platform' &&
        (!cats.length || e.categories.some((c) => cats.includes(c))) &&
        (rx.test(`${e.name} ${e.subcategory || ''}`) || (drx && drx.test(e.whatItDoes || '')))
    )
    .sort((a, b) => a.name.localeCompare(b.name))
    .map((e) => e.id);
}

async function fetchText(url) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 25_000);
  try {
    const res = await fetch(url, { headers: { 'User-Agent': UA }, signal: ctrl.signal });
    if (!res.ok) throw new Error(`${res.status} ${res.statusText} for ${url}`);
    return await res.text();
  } finally {
    clearTimeout(timer);
  }
}

export async function build({ source = null } = {}) {
  let html;
  let toolsJs;
  if (source) {
    html = readFileSync(join(source, 'index.html'), 'utf8');
    toolsJs = readFileSync(join(source, 'tools.js'), 'utf8');
  } else {
    [html, toolsJs] = await Promise.all([fetchText(BASE), fetchText(`${BASE}data/tools.js`)]);
  }

  const rawTools = parseConst(toolsJs, 'TOOLS');
  const rawTasks = parseConst(html, 'TASKS');
  const also = parseJsStringObject(html, 'ALSO');
  const updated = (html.match(/const UPDATED\s*=\s*'([^']+)'/) || [])[1] || null;

  // Sanity: fail loudly instead of wiping the mirror on a partial upstream edit.
  if (!Array.isArray(rawTools) || rawTools.length < 3000) throw new Error(`TOOLS too small: ${rawTools?.length}`);
  if (!Array.isArray(rawTasks) || rawTasks.length < 10) throw new Error(`TASKS too small: ${rawTasks?.length}`);
  const ids = new Set(rawTools.map((t) => t.id));
  if (ids.size !== rawTools.length) throw new Error('Duplicate entry ids in upstream TOOLS');

  const entries = rawTools.map(normalize);
  const byId = new Map(entries.map((e) => [e.id, e]));

  const categories = {};
  const subcategories = {};
  const platforms = {};
  const costs = {};
  for (const e of entries) {
    for (const c of e.categories) categories[c] = (categories[c] || 0) + 1;
    if (e.subcategory) subcategories[e.subcategory] = (subcategories[e.subcategory] || 0) + 1;
    for (const p of e.platforms) platforms[p] = (platforms[p] || 0) + 1;
    if (e.cost) costs[e.cost] = (costs[e.cost] || 0) + 1;
  }
  const facet = (obj) => Object.entries(obj).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([name, count]) => ({ name, count }));

  const workflows = rawTasks.map((t) => ({
    id: t.id,
    name: t.n,
    audience: t.who || null,
    guardrail: t.guard || null,
    steps: t.bullets.map((b) => ({
      label: b.l,
      categories: b.cats || [],
      matches: workflowMatches(entries, b),
    })),
    resourceCount: new Set(t.bullets.flatMap((b) => workflowMatches(entries, b))).size,
  }));

  const ethics = parseProseSection(html, 'ethics');
  const about = parseProseSection(html, 'about');

  const buckets = Array.from({ length: BUCKETS }, (_, i) => `b${String(i).padStart(2, '0')}`);
  const bucketMap = Object.fromEntries(
    buckets.map((b) => [b, entries.filter((e) => bucketForId(e.id) === b).length])
  );

  const index = {
    ...META,
    generatedAt: new Date().toISOString(),
    upstreamUpdated: updated,
    counts: {
      entries: entries.length,
      tools: entries.filter((e) => e.section === 'tool' || e.section === 'gh').length,
      github: entries.filter((e) => e.section === 'gh').length,
      frameworks: entries.filter((e) => e.section === 'dir').length,
      records: entries.filter((e) => e.section === 'records').length,
      platforms: entries.filter((e) => e.section === 'platform').length,
      workflows: workflows.length,
      catalogs: Object.keys(also).length,
      categories: Object.keys(categories).length,
      subcategories: Object.keys(subcategories).length,
      bySection: countBy(entries, 'section'),
      byCostGroup: countBy(entries, 'costGroup'),
    },
    modes: MODES,
    facets: {
      categories: facet(categories),
      subcategories: facet(subcategories),
      platforms: facet(platforms),
      costs: facet(costs),
      countries: facet(countBy(entries.filter((e) => e.country), 'country')),
      states: facet(countBy(entries.filter((e) => e.state), 'state')),
    },
    workflows: workflows.map(({ steps, ...w }) => ({ ...w, steps: steps.map(({ matches, ...s }) => ({ ...s, count: matches.length })) })),
    catalogs: Object.entries(also).map(([name, url]) => ({ name, url })),
    ethics,
    about,
    buckets: bucketMap,
  };

  const slimRows = entries.map(slim);
  let changed = 0;
  if (writeJsonIfChanged(join(OUT, 'index.json'), index)) changed++;
  if (writeCompactJsonIfChanged(join(OUT, 'entries', 'index.json'), { generatedAt: index.generatedAt, entries: slimRows })) changed++;
  for (const bucket of buckets) {
    const body = entries.filter((e) => bucketForId(e.id) === bucket);
    if (writeCompactJsonIfChanged(join(OUT, 'entries', 'buckets', `${bucket}.json`), { generatedAt: index.generatedAt, entries: body })) changed++;
  }
  for (const w of workflows) {
    if (writeCompactJsonIfChanged(join(OUT, 'workflows', `${w.id}.json`), w)) changed++;
  }

  console.log(
    `Digital Selection: ${entries.length} entries, ${workflows.length} workflows, ${Object.keys(also).length} catalogs, ${buckets.length} buckets — ${changed} file(s) changed.`
  );
  // Keep a reference for tests / callers without re-reading the mirror.
  return { index, entries, workflows, byId };
}

const invokedDirectly = process.argv[1] && import.meta.url === `file://${process.argv[1]}`;
if (invokedDirectly) {
  const at = process.argv.indexOf('--source');
  const source = at >= 0 ? process.argv[at + 1] : null;
  build({ source }).catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
