#!/usr/bin/env node
/**
 * Sample DarkNyx's PUBLIC read endpoints into a small, attributed snapshot for
 * the in-site DarkNyx replica at /threatintel/darknyx.
 *
 * REA evidence (Chrome DOM + network, 2026-11-30):
 *  - https://darknyx.com/ is server-rendered with a client-side tab shell and
 *    keyless GET JSON endpoints: /api/stats, /api/tools/status,
 *    /api/ransomware/victims, /api/ransomware/group-info, /api/telegram/channels,
 *    /api/telegram/posts, /api/marketplace/trends, /api/marketplace/history and
 *    /api/onions. /api/search?q=… is keyless too; /previews/ and /api/preview/
 *    are disallowed by robots.txt and are never called.
 *  - The site's Terms prohibit republishing its data AT SCALE without written
 *    permission. We therefore mirror only bounded samples (≤50 rows each), no
 *    page bodies, no screenshots, no upstream code/CSS/images/prose, and every
 *    surface deep-links to the canonical upstream page. Onion addresses are
 *    stored as text and never rendered as clickable links.
 *
 * Output: public/data/darknyx/{index,ransomware,telegram,marketplace,onions}.json
 * Run:    node scripts/sync-darknyx.mjs [--source-dir <dir>]
 */
import { mkdirSync, readFileSync, existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { writeJsonIfChanged } from './lib/write-if-changed.mjs';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const OUT = join(ROOT, 'public', 'data', 'darknyx');
const SITE = 'https://darknyx.com';
const UA = 'Mozilla/5.0 (compatible; pranithjain-sync/1.0; +https://pranithjain.qzz.io)';

const ENDPOINTS = {
  stats: '/api/stats',
  tools: '/api/tools/status',
  victims: '/api/ransomware/victims?limit=30',
  groupVotes: '/api/ransomware/victims?limit=100',
  channels: '/api/telegram/channels',
  posts: '/api/telegram/posts?limit=30',
  trends: '/api/marketplace/trends',
  history: '/api/marketplace/history?days=30',
  onions: '/api/onions?limit=50&offset=0&sort=recent',
  searchCve: '/api/search?q=CVE&limit=8',
  searchLog4j: '/api/search?q=log4j&limit=8',
};

/** Only aggregate mirror facts are kept — no .onion addresses are mirrored. */
export function slimGroupInfo(group, payload) {
  const mirrors = rows(payload, 'mirrors');
  const dates = mirrors
    .map((m) => String(m?.last_scraped_at ?? ''))
    .filter((d) => /^\d{4}-\d{2}-\d{2}/.test(d))
    .sort();
  return {
    group,
    mirrors: {
      total: mirrors.length,
      available: mirrors.filter((m) => m?.available === true).length,
      chat: mirrors.filter((m) => m?.has_chat === true).length,
      adminPanel: mirrors.filter((m) => m?.has_admin_panel === true).length,
      fileShare: mirrors.filter((m) => m?.has_file_share === true).length,
      preview: mirrors.filter((m) => m?.has_preview === true).length,
    },
    scrapedFrom: dates[0] ?? null,
    scrapedTo: dates.at(-1) ?? null,
  };
}

/** A tiny, attributed search sample; onion URLs are never stored as links. */
export function slimSearch(payload, q, limit = 6) {
  return {
    q,
    total: Number(payload?.total) || 0,
    sites: Number(payload?.sites) || 0,
    results: rows(payload, 'results')
      .slice(0, limit)
      .map((r) => ({
        title: safeText(r.title, 120),
        domain: safeText(r.domain, 200),
        category: safeText(r.content_category, 40),
        label: safeText(r.safety_rating?.label, 40),
        severity: safeText(r.safety_rating?.severity, 20),
        isUp: Boolean(r.is_up),
        snippet: safeText(r.snippet, 180),
      }))
      .filter((r) => r.domain || r.title),
  };
}

/** Bounded, string-only copy of an upstream text field. */
export function safeText(value, max = 260) {
  if (typeof value !== 'string') return null;
  const text = value.replace(/\s+/g, ' ').trim();
  if (!text) return null;
  return text.length > max ? `${text.slice(0, max).trimEnd()}…` : text;
}

/** Accept only arrays; upstream occasionally returns an error envelope. */
export function rows(payload, key) {
  const value = payload && typeof payload === 'object' ? payload[key] : null;
  return Array.isArray(value) ? value : [];
}

export function slimStats(payload) {
  const p = payload && typeof payload === 'object' ? payload : {};
  const top = (obj, n) =>
    Object.entries(obj && typeof obj === 'object' ? obj : {})
      .sort((a, b) => Number(b[1] ?? 0) - Number(a[1] ?? 0))
      .slice(0, n)
      .map(([key, count]) => ({ key, count }));
  return {
    domainCount: Number(p.domain_count) || 0,
    pageCount: Number(p.page_count) || 0,
    categories: top(p.category_counts, 20),
    ratings: top(p.rating_counts, 12),
    discovery: top(p.discovery_counts, 3),
  };
}

export function slimVictims(payload, limit = 25) {
  return rows(payload, 'victims')
    .slice(0, limit)
    .map((v) => ({
      id: v.id ?? null,
      group: safeText(v.group_name, 80),
      victim: safeText(v.victim_name, 140),
      discoveredAt: v.discovered_at ?? null,
      description: safeText(v.description, 260),
      link: typeof v.link === 'string' && /^https?:\/\//.test(v.link) ? v.link : null,
      hasScreenshot: Boolean(v.has_screenshot),
      // Hotlinked, never hosted: upstream serves victim screenshots at a
      // predictable public path keyed by the victim id. Only rows whose own
      // API record reports a screenshot carry this URL.
      screenshotUrl:
        Boolean(v.has_screenshot) && /^\d+$/.test(String(v.id))
          ? `${SITE}/ransomware-screens/${v.id}.png`
          : null,
    }))
    .filter((v) => v.victim);
}

export function groupCounts(victims) {
  const counts = new Map();
  for (const v of victims) if (v.group) counts.set(v.group, (counts.get(v.group) ?? 0) + 1);
  return [...counts.entries()].sort((a, b) => b[1] - a[1]).map(([group, count]) => ({ group, count }));
}

export function slimChannels(payload) {
  return rows(payload, 'channels')
    .map((c) => ({
      channel: safeText(c.channel, 80),
      postsInWindow: Number(c.posts_in_window) || 0,
      visiblePosts: Number(c.visible_posts) || 0,
      lastPostAt: c.last_post_at ?? null,
    }))
    .filter((c) => c.channel);
}

export function slimPosts(payload, limit = 25) {
  return rows(payload, 'posts')
    .slice(0, limit)
    .map((p) => ({
      channel: safeText(p.channel, 80),
      postedAt: p.posted_at ?? null,
      url: typeof p.url === 'string' && /^https?:\/\//.test(p.url) ? p.url : null,
      snippet: safeText(p.snippet, 260),
      indicators: Array.isArray(p.indicators) ? p.indicators.filter((i) => typeof i === 'string').slice(0, 8) : [],
      hashtags: Array.isArray(p.hashtags) ? p.hashtags.filter((i) => typeof i === 'string').slice(0, 8) : [],
      linkHosts: rows(p, 'links').map((l) => safeText(l?.host, 80)).filter(Boolean).slice(0, 6),
      attachments: Object.entries(p.attachments && typeof p.attachments === 'object' ? p.attachments : {})
        .filter(([, n]) => typeof n === 'number' && n > 0)
        .slice(0, 6)
        .map(([kind, n]) => ({ kind, count: n })),
    }))
    .filter((p) => p.url || p.snippet);
}

export function slimTrends(payload, limit = 30) {
  return rows(payload, 'trends')
    .filter((t) => typeof t?.domain === 'string' && typeof t?.currency === 'string')
    .sort((a, b) => Number(b.count ?? 0) - Number(a.count ?? 0))
    .slice(0, limit)
    .map((t) => ({
      domain: t.domain,
      currency: t.currency,
      count: Number(t.count) || 0,
      avgPrice: typeof t.avg_price === 'number' ? t.avg_price : null,
      minPrice: typeof t.min_price === 'number' ? t.min_price : null,
      maxPrice: typeof t.max_price === 'number' ? t.max_price : null,
    }));
}

/** Last 14 daily points per category/currency series, not the whole history. */
export function slimHistory(payload, points = 14) {
  return rows(payload, 'series')
    .slice(0, 20)
    .map((s) => ({
      category: safeText(s.category, 80),
      currency: safeText(s.currency, 12),
      points: rows(s, 'points').slice(-points).map((d) => ({
        day: d.day,
        pages: Number(d.pages) || 0,
        domains: Number(d.domains) || 0,
        median: typeof d.median === 'number' ? d.median : null,
      })),
    }));
}

export function slimOnions(payload, limit = 50) {
  const p = payload && typeof payload === 'object' ? payload : {};
  const facets =
    p.facets && typeof p.facets === 'object'
      ? Object.fromEntries(
          Object.entries(p.facets).map(([k, v]) => [
            k,
            Object.entries(v && typeof v === 'object' ? v : {})
              .sort((a, b) => Number(b[1] ?? 0) - Number(a[1] ?? 0))
              .slice(0, 12)
              .map(([key, count]) => ({ key, count })),
          ])
        )
      : {};
  return {
    total: Number(p.total) || 0,
    facets,
    results: rows(p, 'results')
      // Keep the sample security-relevant; adult titles are not mirrored.
      .filter((r) => r?.type !== 'adult')
      .slice(0, limit)
      .map((r) => ({
        host: safeText(r.host, 200),
        title: safeText(r.title, 120),
        type: safeText(r.type, 40),
        label: safeText(r.label, 40),
        severity: safeText(r.severity, 20),
        isUp: Boolean(r.is_up),
        firstSeenAt: r.first_seen_at ?? null,
        lastSeenAt: r.last_seen_at ?? null,
        pageCount: Number(r.page_count) || 0,
      }))
      .filter((r) => r.host),
  };
}

async function main() {
  const srcArg = process.argv.indexOf('--source-dir');
  const offline = srcArg > 0 ? process.argv[srcArg + 1] : null;
  const fetchJson = async (path) => {
    const res = await fetch(`${SITE}${path}`, {
      headers: { 'user-agent': UA, accept: 'application/json' },
      signal: AbortSignal.timeout(45_000),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.json();
  };
  const payloads = {};
  for (const [name, path] of Object.entries(ENDPOINTS)) {
    try {
      payloads[name] = offline
        ? JSON.parse(readFileSync(join(offline, `${name}.json`), 'utf8'))
        : await fetchJson(path);
      console.log(`  · ${name}: ok`);
    } catch (e) {
      console.warn(`  ! ${name}: ${e.message}`);
      payloads[name] = null;
    }
  }
  if (!existsSync(OUT)) mkdirSync(OUT, { recursive: true });

  const stats = slimStats(payloads.stats);
  const victims = slimVictims(payloads.victims);
  const channels = slimChannels(payloads.channels);
  const posts = slimPosts(payloads.posts);
  const trends = slimTrends(payloads.trends);
  const history = slimHistory(payloads.history);
  const onions = slimOnions(payloads.onions);
  const toolStatus = payloads.tools && typeof payloads.tools === 'object' ? payloads.tools : {};

  // Group coverage: the 100-victim response is used only to rank groups; the
  // victims themselves are not stored. Group details are aggregate mirror
  // counts — no .onion addresses are copied.
  const voteCounts = new Map();
  for (const v of rows(payloads.groupVotes, 'victims')) {
    const g = typeof v?.group_name === 'string' ? v.group_name : null;
    if (g) voteCounts.set(g, (voteCounts.get(g) ?? 0) + 1);
  }
  const topGroups = [...voteCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6).map(([g]) => g);
  const groupDetails = [];
  for (const g of topGroups) {
    try {
      const info = offline
        ? JSON.parse(readFileSync(join(offline, `group-${g.replace(/[^a-z0-9-]/gi, '')}.json`), 'utf8'))
        : await fetchJson(`/api/ransomware/group-info?group=${encodeURIComponent(g)}`);
      groupDetails.push({ ...slimGroupInfo(g, info), victimHits: voteCounts.get(g) ?? 0 });
    } catch (e) {
      console.warn(`  ! group ${g}: ${e.message}`);
    }
  }

  const searchSamples = [
    slimSearch(payloads.searchCve, 'CVE'),
    slimSearch(payloads.searchLog4j, 'log4j'),
  ];

  const note =
    'Bounded factual sample of DarkNyx public read endpoints. DarkNyx Terms prohibit republishing its data at scale, so no full crawl, page bodies, screenshots or upstream prose/code/CSS are vendored — the few victim thumbnails shown are hotlinked from DarkNyx and attributed. Safety labels are automatic signals, not verdicts. Onion addresses are text, never links. Every surface deep-links upstream.';

  writeJsonIfChanged(join(OUT, 'index.json'), {
    generatedAt: new Date().toISOString(),
    source: 'DarkNyx',
    sourceUrl: SITE,
    note,
    stats,
    toolsStatus: toolStatus,
    counts: {
      victims: victims.length,
      channels: channels.length,
      posts: posts.length,
      trends: trends.length,
      onions: onions.results.length,
      onionCatalogTotal: onions.total,
      groups: groupDetails.length,
      searchResults: searchSamples.reduce((n, s) => n + s.results.length, 0),
    },
    tabs: [
      { id: 'search', label: 'Search', path: '/' },
      { id: 'ransomware', label: 'Ransomware', path: '/?tab=ransomware' },
      { id: 'telegram', label: 'Telegram', path: '/?tab=telegram' },
      { id: 'marketplace', label: 'Marketplace', path: '/?tab=marketplace' },
      { id: 'directory', label: 'Onion Directory', path: '/onion-directory/' },
      { id: 'tools', label: 'Tools', path: '/?tab=tools' },
      { id: 'crypto', label: 'Crypto Tracer', path: '/?tab=crypto' },
      { id: 'safety', label: 'Safety Guide', path: '/safety-guide/' },
      { id: 'pro', label: 'Alerts & API', path: '/pro/' },
    ],
  });
  writeJsonIfChanged(join(OUT, 'ransomware.json'), {
    generatedAt: new Date().toISOString(),
    sourceUrl: `${SITE}/?tab=ransomware`,
    total: Number(payloads.victims?.total) || victims.length,
    groups: groupCounts(victims),
    victims,
  });
  writeJsonIfChanged(join(OUT, 'telegram.json'), {
    generatedAt: new Date().toISOString(),
    sourceUrl: `${SITE}/?tab=telegram`,
    windowDays: Number(payloads.channels?.window_days) || 7,
    channels,
    posts,
  });
  writeJsonIfChanged(join(OUT, 'marketplace.json'), {
    generatedAt: new Date().toISOString(),
    sourceUrl: `${SITE}/?tab=marketplace`,
    trends,
    history,
  });
  writeJsonIfChanged(join(OUT, 'onions.json'), {
    generatedAt: new Date().toISOString(),
    sourceUrl: `${SITE}/onion-directory/`,
    total: onions.total,
    facets: onions.facets,
    results: onions.results,
  });
  writeJsonIfChanged(join(OUT, 'groups.json'), {
    generatedAt: new Date().toISOString(),
    sourceUrl: `${SITE}/?tab=ransomware`,
    note: 'Aggregate mirror coverage from public group-info responses. No onion addresses are mirrored.',
    groups: groupDetails,
  });
  writeJsonIfChanged(join(OUT, 'search.json'), {
    generatedAt: new Date().toISOString(),
    sourceUrl: `${SITE}/`,
    note: 'Tiny sample of public search responses. Onion addresses are text only, never links.',
    queries: searchSamples,
  });

  console.log(
    `  ✓ DarkNyx: ${victims.length} victims, ${posts.length} posts, ${trends.length} trends, ${onions.results.length} onions sampled → ${OUT}\n`
  );
  if (!Object.values(payloads).some(Boolean)) throw new Error('no upstream endpoint responded');
}

const invoked = process.argv[1] && pathToFileURL(process.argv[1]).href === pathToFileURL(fileURLToPath(import.meta.url)).href;
if (invoked) main().catch((e) => { console.error(`darknyx sync failed: ${e.message}`); process.exit(1); });
