#!/usr/bin/env node
/**
 * Mirror public, server-rendered metadata from breach.house into
 * public/data/breachhouse/.
 *
 * LICENCE / ROBOTS DISCIPLINE:
 *   - robots.txt: Allow: / but Disallow: /api/, /admin_panel, /account,
 *     /alerts, /login, /logout. This builder ONLY fetches public HTML pages —
 *     never the JSON API (which is paid/token-gated anyway).
 *   - The site is "© BreachHouse. All rights reserved" — no reuse licence.
 *     We therefore store factual machine metadata only (target name, actor,
 *     country code, sector, discovery date, leak status, counts) plus a deep
 *     link to the canonical upstream record. No upstream code, CSS, images,
 *     article prose, Telegram links, screenshots or stolen-content text are
 *     vendored. Hidden <tr class="details-row"> blocks are never parsed.
 *
 * Output: public/data/breachhouse/{index.json,victims.json,groups.json,
 *         breaches.json,leads.json,stealers.json,sectors.json,countries.json}
 * Run:    node scripts/build-breachhouse-manifest.mjs
 *         node scripts/build-breachhouse-manifest.mjs --source <dir>
 */
import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { writeCompactJsonIfChanged, writeJsonIfChanged } from './lib/write-if-changed.mjs';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const OUT = join(ROOT, 'public', 'data', 'breachhouse');
const SITE = 'https://breach.house';
const UA = 'Mozilla/5.0 (compatible; pranithjain-sync/1.0; +https://pranithjain.qzz.io)';
const PAGES = {
  home: '/', victims: '/all-victims', groups: '/groups', sectors: '/categories',
  countries: '/countries', breaches: '/all_breaches', leads: '/all_leads', stealers: '/all_stealers',
};

const argValue = (flag) => {
  const i = process.argv.indexOf(flag);
  return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : null;
};
const unescapeHtml = (s) => String(s ?? '')
  .replace(/&#39;/g, "'").replace(/&quot;/g, '"').replace(/&lt;/g, '<')
  .replace(/&gt;/g, '>').replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim();
const attr = (tagText, name) => {
  const m = tagText.match(new RegExp(`${name}="([^"]*)"`, 'i'));
  return m ? unescapeHtml(m[1]) : null;
};
const clip = (s, n = 200) => (typeof s === 'string' ? s.slice(0, n) : '');

/** Parse one of the `ls-ledger` / `av-ledger` data-row tables.
 *  Only the visible row metadata is read — the hidden details-row (which can
 *  contain gated Telegram content) is deliberately ignored. */
export function parseBreachLedger(html, pathPrefix) {
  const rows = [];
  const rowRe = /<tr\s+class="data-row"([^>]*)>([\s\S]*?)<\/tr>/gi;
  for (const m of String(html ?? '').matchAll(rowRe)) {
    const attrs = m[1];
    const body = m[2];
    const link = body.match(new RegExp(`href="(/${pathPrefix}/[^"]+)"`, 'i'));
    const target = body.match(/<strong class="target">([\s\S]*?)<\/strong>/i);
    if (!link || !target) continue;
    const time = body.match(/<time\s+datetime="([^"]+)"/i);
    const group = body.match(/href="\/groups\/[^"]+"[^>]*>([\s\S]*?)<\/a>/i);
    const sector = body.match(/href="\/category\/([^"]+)"[^>]*>([\s\S]*?)<\/a>/i);
    rows.push({
      id: decodeURIComponent(link[1].split('/').pop()),
      target: clip(unescapeHtml(target[1]), 200),
      group: attr(attrs, 'data-group') ?? (group ? unescapeHtml(group[1]) : null),
      country: attr(attrs, 'data-country') || null,
      sector: sector ? unescapeHtml(sector[2]) : null,
      sectorSlug: sector ? sector[1] : null,
      leakStatus: attr(attrs, 'data-leak') || null,
      discovered: time ? time[1] : null,
      url: `${SITE}${link[1]}`,
    });
  }
  return rows;
}

/** Parse the group-card grid on /groups. */
export function parseBreachGroups(html) {
  const rows = [];
  for (const m of String(html ?? '').matchAll(/<div\s+class="group-card"([^>]*)>/gi)) {
    const slug = attr(m[1], 'data-name');
    if (!slug) continue;
    rows.push({
      slug: slug.toLowerCase().replace(/[^a-z0-9]+/g, '-'),
      name: slug,
      targets: Number(attr(m[1], 'data-count')) || 0,
      recent: attr(m[1], 'data-recent') || null,
      url: `${SITE}/groups/${encodeURIComponent(slug.toLowerCase().replace(/[^a-z0-9]+/g, '-'))}`,
    });
  }
  return dedupeBy(rows, 'slug');
}

/** Parse the country cards on /countries (counts per record type). */
export function parseBreachCountries(html) {
  const rows = [];
  for (const m of String(html ?? '').matchAll(/<li\s+class="ct-card"([^>]*)>/gi)) {
    const value = attr(m[1], 'data-v') ?? '';
    const code = value.match(/\b([A-Z]{2})$/)?.[1] ?? null;
    if (!code || !/^[A-Z]{2}$/.test(code)) continue;
    rows.push({
      code,
      name: value.replace(/\s+[A-Z]{2}$/, '').trim(),
      ransomware: Number(attr(m[1], 'data-r')) || 0,
      breaches: Number(attr(m[1], 'data-b')) || 0,
      leads: Number(attr(m[1], 'data-l')) || 0,
      total: Number(attr(m[1], 'data-t')) || 0,
      url: `${SITE}/country/${code}`,
    });
  }
  return dedupeBy(rows, 'code');
}

/** Parse the sector cards on /categories. */
export function parseBreachSectors(html) {
  const rows = [];
  const re = /<a\s+class="sector-card__head"\s+href="\/category\/([^"]+)"[^>]*>([\s\S]*?)<\/a>/gi;
  for (const m of String(html ?? '').matchAll(re)) {
    const name = m[2].match(/<span class="sector-card__name">([\s\S]*?)<\/span>/i);
    const count = m[2].match(/<span class="sector-card__n">([\s\S]*?)<\/span>/i);
    rows.push({
      slug: m[1],
      name: name ? unescapeHtml(name[1]) : m[1],
      victims: Number((count ? unescapeHtml(count[1]) : '0').replace(/,/g, '')) || 0,
      url: `${SITE}/category/${m[1]}`,
    });
  }
  return dedupeBy(rows, 'slug');
}

function dedupeBy(rows, key) {
  const seen = new Set();
  return rows.filter((r) => (seen.has(r[key]) ? false : (seen.add(r[key]), true)));
}

async function fetchText(url) {
  const res = await fetch(url, { headers: { 'user-agent': UA, accept: 'text/html' } });
  if (!res.ok) throw new Error(`${url} → HTTP ${res.status}`);
  return res.text();
}

async function main() {
  const source = argValue('--source');
  const pages = {};
  for (const [key, path] of Object.entries(PAGES)) {
    pages[key] = source ? readFileSync(join(source, `${key}.html`), 'utf8') : await fetchText(`${SITE}${path}`);
  }

  const victims = parseBreachLedger(pages.victims, 'ransomware-victim');
  const groups = parseBreachGroups(pages.groups);
  const sectors = parseBreachSectors(pages.sectors);
  const countries = parseBreachCountries(pages.countries);
  const breaches = parseBreachLedger(pages.breaches, 'breach');
  const leads = parseBreachLedger(pages.leads, 'lead');
  const stealers = parseBreachLedger(pages.stealers, 'stealer');

  const generatedAt = new Date().toISOString();
  const upstream = {
    site: SITE,
    robots: `${SITE}/robots.txt`,
    licence: 'All rights reserved — metadata-only mirror with upstream deep links',
    apiAccess: 'Public HTML only — /api/ is disallowed by robots.txt and token-gated',
    disclaimer: `${SITE}/disclaimer`,
    pages: Object.fromEntries(Object.entries(PAGES).map(([k, p]) => [k, `${SITE}${p}`])),
  };
  const counts = {
    victims: victims.length, groups: groups.length, sectors: sectors.length, countries: countries.length,
    breaches: breaches.length, leads: leads.length, stealers: stealers.length,
  };
  const notes = [
    'Public HTML pages only — no JSON API calls, no authenticated surfaces.',
    'Factual metadata + deep links only: no upstream prose, code, CSS, images or gated Telegram content.',
    'Hidden details rows on listing pages are never parsed or stored.',
    'Upstream claims no reuse licence; this mirror is a factual reference, not a redistribution of upstream content.',
  ];
  const index = {
    generatedAt, upstream, counts, notes,
    victims: victims.slice(0, 30), groups, sectors, countries: countries.slice(0, 30),
    breaches: breaches.slice(0, 30), leads: leads.slice(0, 30), stealers: stealers.slice(0, 30),
  };

  mkdirSync(OUT, { recursive: true });
  writeJsonIfChanged(join(OUT, 'index.json'), index);
  writeCompactJsonIfChanged(join(OUT, 'victims.json'), { generatedAt, count: victims.length, victims });
  writeCompactJsonIfChanged(join(OUT, 'groups.json'), { generatedAt, count: groups.length, groups });
  writeCompactJsonIfChanged(join(OUT, 'breaches.json'), { generatedAt, count: breaches.length, breaches });
  writeCompactJsonIfChanged(join(OUT, 'leads.json'), { generatedAt, count: leads.length, leads });
  writeCompactJsonIfChanged(join(OUT, 'stealers.json'), { generatedAt, count: stealers.length, stealers });
  writeCompactJsonIfChanged(join(OUT, 'sectors.json'), { generatedAt, count: sectors.length, sectors });
  writeCompactJsonIfChanged(join(OUT, 'countries.json'), { generatedAt, count: countries.length, countries });

  console.log(
    `[breachhouse] victims=${victims.length} groups=${groups.length} sectors=${sectors.length} ` +
      `countries=${countries.length} breaches=${breaches.length} leads=${leads.length} stealers=${stealers.length}`
  );
}

if (process.argv[1] && import.meta.url === `file://${process.argv[1]}`) {
  main().catch((e) => {
    console.error(`[breachhouse] build failed: ${e.message}`);
    process.exit(1);
  });
}
