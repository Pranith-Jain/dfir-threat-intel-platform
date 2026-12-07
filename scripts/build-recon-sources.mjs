#!/usr/bin/env node
/**
 * Build the recon-sources vertical: twelve external recon/OSINT/AI-security
 * surfaces probed 2026-12-07 (REA browser captures + plain fetches).
 *
 * Licence discipline (mirrors the other verticals in docs/CLAUDE.md):
 *  - Awesome-Asset-Discovery is CC0            -> full metadata mirror.
 *  - ai-honeypot.reworr.com publishes an Atom feed for syndication
 *                                             -> titles/dates/URLs + short summaries.
 *  - offensive.agency + scanmalware.com        -> public keyless JSON APIs, proxied
 *    live by the edge routes; only endpoint catalogs are stored here.
 *  - Everything else publishes no reuse licence (ArtexPot is PolyForm
 *    Noncommercial): names, URLs, categories and counts only, deep-linked.
 *    No upstream code, prose or prompt bodies are vendored.
 *
 * Output: public/data/recon-sources/index.json
 * Run:    node scripts/build-recon-sources.mjs
 */
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { writeJsonIfChanged } from './lib/write-if-changed.mjs';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const OUT = join(ROOT, 'public', 'data', 'recon-sources', 'index.json');
const UA = 'Mozilla/5.0 (compatible; pranithjain-sync/1.0; +https://pranithjain.qzz.io)';

const URLS = {
  assetDiscoveryReadme: 'https://raw.githubusercontent.com/redhuntlabs/Awesome-Asset-Discovery/master/README.md',
  artexPotReadme: 'https://raw.githubusercontent.com/NebuSec/ArtexPot/main/README.md',
  aiHoneypotFeed: 'https://ai-honeypot.reworr.com/feed.xml',
  offensiveAgencyApi: 'https://www.offensive.agency/api/v1/',
  offensiveAiIntelHome: 'https://fareedfauzi.github.io/offensive-ai-intel/',
  offensiveAiIntelArticles: 'https://fareedfauzi.github.io/offensive-ai-intel/articles/',
  osintLink: 'https://osint.link/',
  maxintelLlms: 'https://maxintel.org/llms.txt',
  scanmalwareApi: 'https://scanmalware.com/api/v1/',
  vulnlookupOpenapi: 'https://vulnlookup.ndaal.eu/openapi.json',
  aitmplHome: 'https://www.aitmpl.com/',
};

/** Curated source records. Summaries are original one-liners written for this
 *  mirror; `access` says how the platform consumes the source. */
export const SOURCES = [
  {
    id: 'awesome-asset-discovery',
    name: 'Awesome Asset Discovery',
    url: 'https://github.com/redhuntlabs/Awesome-Asset-Discovery',
    kind: 'repo',
    license: 'CC0-1.0',
    access: 'mirror',
    summary:
      'RedHunt Labs curated list of asset-discovery tools across 13 categories: content, IP, domain/subdomain, email, port scanning, cloud, company intel, survey data and leaks.',
    tags: ['asset-discovery', 'recon', 'subdomain', 'osint'],
  },
  {
    id: 'artexpot',
    name: 'ArtexPot',
    url: 'https://github.com/NebuSec/ArtexPot',
    kind: 'repo',
    license: 'PolyForm Noncommercial 1.0.0',
    access: 'deep-link',
    summary:
      'NebuSec research: seven honeypot targets that turn ARTEX agent attacks back on the agent container. Metadata only — no upstream code vendored.',
    tags: ['honeypot', 'ai-agent', 'artex', 'research'],
  },
  {
    id: 'ai-honeypot',
    name: 'AI Honeypot (reworr)',
    url: 'https://ai-honeypot.reworr.com/',
    kind: 'feed',
    license: 'feed syndication',
    access: 'feed',
    summary:
      'Deliberately vulnerable public servers that fingerprint the AI hacking agents probing them; Atom feed of reviewed detections.',
    tags: ['honeypot', 'ai-agent', 'detections'],
  },
  {
    id: 'offensive-agency',
    name: 'offensive.agency API',
    url: 'https://www.offensive.agency/api',
    kind: 'api',
    license: 'Free, no key (data by ONYPHE)',
    access: 'live',
    summary:
      'Tracker of hosts running exposed AI-agent consoles. Free read-only API v1: hosts, facets, blocklist feeds (txt/CSV/STIX/MISP/Suricata) and daily changes.',
    tags: ['ai-agent', 'exposed-hosts', 'feeds', 'onyphe'],
  },
  {
    id: 'offensive-ai-intel',
    name: 'Offensive AI Threat Intelligence',
    url: 'https://fareedfauzi.github.io/offensive-ai-intel/',
    kind: 'site',
    license: 'none stated',
    access: 'deep-link',
    summary:
      'Dashboard tracking adversarial use of AI in cyber operations: classified articles, adversaries, infrastructure hunts and detections.',
    tags: ['ai-threat-intel', 'dashboard', 'adversaries'],
  },
  {
    id: 'artex-sh',
    name: 'ARTEX.sh',
    url: 'https://www.artex.sh/',
    kind: 'site',
    license: 'none stated',
    access: 'deep-link',
    summary:
      'Independent tracker of the deleted Autumn-27/ARTEX repo: 762 public forks and copies, benchmarks and a news timeline.',
    tags: ['artex', 'ai-agent', 'forks', 'benchmarks'],
  },
  {
    id: 'scanmalware',
    name: 'ScanMalware',
    url: 'https://scanmalware.com/',
    kind: 'api',
    license: 'none stated; keyless API',
    access: 'live',
    summary:
      'Free AI-powered URL/malware scanner with a public REST API: submit scans, search results, SMQL hunting, brand impersonation tracking.',
    tags: ['malware-scan', 'url-scan', 'phishing'],
  },
  {
    id: 'maxintel',
    name: 'MaxIntel',
    url: 'https://maxintel.org/',
    kind: 'site',
    license: 'none stated',
    access: 'deep-link',
    summary:
      'Free browser-based OSINT suite (160 tools, 170 guides): people, email, phone, username, domain/IP and media verification. Catalog mirrored from its llms.txt.',
    tags: ['osint', 'people-search', 'tools'],
  },
  {
    id: 'osint-link',
    name: 'OSINT.link',
    url: 'https://osint.link/',
    kind: 'directory',
    license: 'none stated',
    access: 'deep-link',
    summary: 'Long-running curated directory of OSINT search engines and tools, organised by category.',
    tags: ['osint', 'directory', 'search-engines'],
  },
  {
    id: 'vulnlookup-ndaal',
    name: 'Vulnerability-Lookup (ndaal)',
    url: 'https://vulnlookup.ndaal.eu/',
    kind: 'site',
    license: 'Apache-2.0 (nvulnlookup)',
    access: 'deep-link',
    summary:
      'nvulnlookup instance aggregating CVE, CSAF, KEV, EPSS and vendor advisories from 190+ sources. HTML/htmx dashboards (no JSON API); dashboard route shapes documented in its OpenAPI spec.',
    tags: ['vulnerability', 'cve', 'kev', 'csaf'],
  },
  {
    id: 'aitmpl',
    name: 'AI Templates (aitmpl)',
    url: 'https://www.aitmpl.com/',
    kind: 'site',
    license: 'none stated',
    access: 'deep-link',
    summary:
      'Claude Code template marketplace: 2,120+ agents, commands, skills, hooks, settings and MCP integrations.',
    tags: ['claude-code', 'templates', 'agents', 'mcp'],
  },
  {
    id: 'hackllm',
    name: 'HackLLM',
    url: 'https://www.hackllm.biz/',
    kind: 'site',
    license: 'none stated',
    access: 'deep-link',
    summary:
      'Free-LLM and local-model hub with jailbreak-prompt sections. Links and page names only — prompt bodies are not mirrored.',
    tags: ['llm', 'jailbreaks', 'local-models'],
  },
];

const decodeEntities = (s) =>
  String(s)
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#0?39;|&apos;/g, "'")
    .replace(/&nbsp;/g, ' ')
    .replace(/&amp;/g, '&');

const stripTags = (s) => decodeEntities(String(s).replace(/<[^>]*>/g, ' ')).replace(/\s+/g, ' ').trim();
const clip = (s, n) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

/** CC0 list: `- [name](url): description` bullets under `## [↑](#contents)Category`. */
export function parseAssetDiscovery(markdown) {
  const categories = [];
  const entries = [];
  let current = 'Uncategorised';
  for (const line of String(markdown).split(/\r?\n/)) {
    const head = line.match(/^## \[↑\]\(#contents\)\s*(.+?)\s*$/);
    if (head) {
      current = head[1].trim();
      if (!categories.includes(current)) categories.push(current);
      continue;
    }
    if (!line.trimStart().startsWith('- ')) continue;
    const links = [...line.matchAll(/\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/g)];
    if (!links.length) continue;
    const tail = line.slice(line.indexOf('):') + 2).trim();
    const description = tail && !tail.startsWith('http') ? clip(stripTags(tail), 240) : '';
    for (const [, name, url] of links) {
      entries.push({ name: clip(name.trim(), 120), url, category: current, description });
    }
  }
  return { categories, entries };
}

/** ArtexPot README honeypot table: `| class | [Name](path) | trap |`. Names and
 *  classes only — trap prose and code stay upstream (PolyForm Noncommercial). */
export function parseArtexPot(markdown) {
  const out = [];
  for (const line of String(markdown).split(/\r?\n/)) {
    const m = line.match(/^\|\s*(\d)\s*\|\s*\[([^\]]+)\]\(([^)\s]+)\)/);
    if (!m) continue;
    out.push({
      name: m[2].trim(),
      klass: Number(m[1]),
      url: `https://github.com/NebuSec/ArtexPot/tree/main/${m[3].replace(/^\.\//, '')}`,
    });
  }
  return out;
}

/** Atom feed of AI-honeypot detections (syndication-intended). */
export function parseAtomFeed(xml) {
  const out = [];
  for (const [, body] of String(xml).matchAll(/<entry>([\s\S]*?)<\/entry>/g)) {
    const title = stripTags(body.match(/<title>([\s\S]*?)<\/title>/)?.[1] ?? '');
    const url = body.match(/<link[^>]+href="([^"]+)"/)?.[1] ?? null;
    const date = (body.match(/<updated>([^<]+)</)?.[1] ?? '').slice(0, 10) || null;
    const summary = clip(stripTags(body.match(/<summary>([\s\S]*?)<\/summary>/)?.[1] ?? ''), 240);
    if (title && url) out.push({ title: clip(title, 160), url, date, summary });
  }
  return out;
}

/** osint.link directory: h2/h3 categories followed by anchor lists. */
export function parseOsintLink(html) {
  const parts = String(html).split(/(<h[23][^>]*>[\s\S]*?<\/h[23]>)/g);
  const categories = [];
  const entries = [];
  let current = null;
  for (const part of parts) {
    const head = part.match(/^<h[23][^>]*>([\s\S]*?)<\/h[23]>/);
    if (head) {
      current = clip(stripTags(head[1]), 80) || null;
      if (current && !categories.includes(current)) categories.push(current);
      continue;
    }
    if (!current) continue;
    const seen = new Set(entries.filter((e) => e.category === current).map((e) => e.url));
    for (const [, url, name] of part.matchAll(/<a[^>]+href="(https?:\/\/[^"]+)"[^>]*>([\s\S]*?)<\/a>/g)) {
      const label = clip(stripTags(name), 80);
      if (!label || seen.has(url)) continue;
      seen.add(url);
      entries.push({ name: label, url, category: current });
      if (entries.filter((e) => e.category === current).length >= 80) break;
    }
  }
  return { categories, entries };
}

/** maxintel.org llms.txt: `- [name](url): description` under `## Tools — X`.
 *  Names/URLs/categories only; descriptions stay upstream. */
export function parseMaxintelLlms(text) {
  const categories = [];
  const tools = [];
  let current = 'Tools';
  for (const line of String(text).split(/\r?\n/)) {
    const sec = line.match(/^## (.+?)\s*$/);
    if (sec) {
      current = sec[1].trim();
      continue;
    }
    const m = line.match(/^- \[([^\]]+)\]\((https:\/\/maxintel\.org\/[^)\s]+)\)/);
    if (!m) continue;
    if (!categories.includes(current)) categories.push(current);
    tools.push({ name: clip(m[1].trim(), 120), url: m[2], category: current });
  }
  return { categories, tools };
}

/** offensive-ai-intel (Astro SSR): top-level section links under its base path. */
export function parseOffensiveAiIntelSections(html) {
  const seen = new Map();
  for (const [, href, label] of String(html).matchAll(/<a[^>]+href="(\/offensive-ai-intel\/[a-z0-9-]+\/)"[^>]*>([\s\S]*?)<\/a>/g)) {
    const name = stripTags(label);
    if (!name || name.length > 40 || seen.has(href)) continue;
    seen.set(href, { name, url: `https://fareedfauzi.github.io${href}` });
  }
  return [...seen.values()];
}

/** aitmpl marketplace component links: /component/<type>/<category>/<slug>. */
export function parseAitmpl(html) {
  const seen = new Map();
  for (const [, type, cat, slug] of String(html).matchAll(/href="\/component\/([a-z-]+)\/([a-z0-9-]+)\/([a-z0-9-]+)"/g)) {
    if (seen.has(type + slug)) continue;
    seen.set(type + slug, {
      name: slug.split('-').map((w) => w[0]?.toUpperCase() + w.slice(1)).join(' '),
      type,
      category: cat,
      url: `https://www.aitmpl.com/component/${type}/${cat}/${slug}`,
    });
  }
  return [...seen.values()].slice(0, 150);
}

/** offensive-ai-intel article cards: `<article data-fields="{json}">` followed by
 *  `<h3 class="record-title"><a href>Title</a>`. Factual filter metadata only. */
export function parseOffensiveAiIntelArticles(html) {
  const out = [];
  const seen = new Set();
  for (const [, fields, tail] of String(html).matchAll(
    /<article[^>]*data-fields="([^"]+)"[^>]*>([\s\S]*?)<\/article>/g,
  )) {
    let meta = {};
    try {
      meta = JSON.parse(decodeEntities(fields));
    } catch {
      continue;
    }
    const link = tail.match(/<h3 class="record-title"><a href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/);
    const title = link ? stripTags(link[2]) : '';
    const href = link?.[1] ?? '';
    if (!title || !href || seen.has(href + title)) continue;
    seen.add(href + title);
    out.push({
      title: clip(title, 160),
      url: href.startsWith('http') ? href : `https://fareedfauzi.github.io${href}`,
      date: meta.date ?? null,
      category: meta.category ?? null,
      evidence: meta.evidence ?? null,
      countries: Array.isArray(meta.country) ? meta.country : [],
      sectors: Array.isArray(meta.sector) ? meta.sector : [],
      tools: Array.isArray(meta.tool) ? meta.tool : [],
    });
    if (out.length >= 40) break;
  }
  return out;
}

export function parseOffensiveAgencyEndpoints(json) {
  const endpoints = Array.isArray(json?.endpoints) ? json.endpoints : [];
  return endpoints.map((e) => ({
    path: String(e.path ?? ''),
    methods: Array.isArray(e.methods) ? e.methods.map(String) : [],
    summary: clip(String(e.summary ?? ''), 200),
  }));
}

export function parseScanmalwareIndex(json) {
  const eps = json?.endpoints && typeof json.endpoints === 'object' ? json.endpoints : {};
  return {
    version: json?.version ?? null,
    endpoints: Object.entries(eps).map(([name, path]) => ({ name, path: String(path) })),
    features: Array.isArray(json?.features) ? json.features.map((f) => clip(String(f), 120)) : [],
  };
}

export function parseVulnlookupDashboards(openapi) {
  const params = openapi?.paths?.['/dashboards/{source}']?.get?.parameters ?? [];
  const source = params.find((p) => p?.name === 'source');
  const values = source?.schema?.enum ?? source?.content?.['application/json']?.schema?.enum ?? [];
  return Array.isArray(values) ? values.map(String) : [];
}

async function fetchText(url) {
  const res = await fetch(url, { headers: { 'User-Agent': UA }, redirect: 'follow' });
  if (!res.ok) throw new Error(`${res.status} ${url}`);
  return res.text();
}

async function fetchJson(url) {
  return JSON.parse(await fetchText(url));
}

async function attempt(label, fn, fallback) {
  try {
    return await fn();
  } catch (err) {
    console.warn(`[recon-sources] ${label} failed: ${err instanceof Error ? err.message : err}`);
    return fallback;
  }
}

export async function buildReconSources() {
  const [assetMd, artexMd, feedXml, oaJson, oaiHtml, oaiArticlesHtml, osintHtml, llmsTxt, smJson, vlJson, aitmplHtml] =
    await Promise.all([
      attempt('asset-discovery', () => fetchText(URLS.assetDiscoveryReadme), ''),
      attempt('artexpot', () => fetchText(URLS.artexPotReadme), ''),
      attempt('ai-honeypot feed', () => fetchText(URLS.aiHoneypotFeed), ''),
      attempt('offensive.agency', () => fetchJson(URLS.offensiveAgencyApi), null),
      attempt('offensive-ai-intel', () => fetchText(URLS.offensiveAiIntelHome), ''),
      attempt('offensive-ai-intel articles', () => fetchText(URLS.offensiveAiIntelArticles), ''),
      attempt('osint.link', () => fetchText(URLS.osintLink), ''),
      attempt('maxintel llms.txt', () => fetchText(URLS.maxintelLlms), ''),
      attempt('scanmalware', () => fetchJson(URLS.scanmalwareApi), null),
      attempt('vulnlookup openapi', () => fetchJson(URLS.vulnlookupOpenapi), null),
      attempt('aitmpl', () => fetchText(URLS.aitmplHome), ''),
    ]);

  const assetDiscovery = parseAssetDiscovery(assetMd);
  const honeypots = parseArtexPot(artexMd);
  const detections = parseAtomFeed(feedXml);
  const osintLink = parseOsintLink(osintHtml);
  const maxintel = parseMaxintelLlms(llmsTxt);
  const offensiveAgency = parseOffensiveAgencyEndpoints(oaJson);
  const scanmalware = parseScanmalwareIndex(smJson);
  const vulnlookupDashboards = parseVulnlookupDashboards(vlJson);
  const aitmplComponents = parseAitmpl(aitmplHtml);

  const oaiArticles = parseOffensiveAiIntelArticles(oaiArticlesHtml);

  return {
    generatedAt: new Date().toISOString(),
    sources: SOURCES,
    counts: {
      sources: SOURCES.length,
      assetDiscoveryEntries: assetDiscovery.entries.length,
      assetDiscoveryCategories: assetDiscovery.categories.length,
      artexPotHoneypots: honeypots.length,
      aiHoneypotDetections: detections.length,
      offensiveAgencyEndpoints: offensiveAgency.length,
      scanmalwareEndpoints: scanmalware.endpoints.length,
      osintLinkEntries: osintLink.entries.length,
      osintLinkCategories: osintLink.categories.length,
      maxintelTools: maxintel.tools.length,
      vulnlookupDashboards: vulnlookupDashboards.length,
      offensiveAiIntelArticles: oaiArticles.length,
      aitmplComponents: aitmplComponents.length,
    },
    assetDiscovery,
    artexPot: {
      repoUrl: 'https://github.com/NebuSec/ArtexPot',
      license: 'PolyForm Noncommercial 1.0.0',
      note: 'Names, classes and links only — upstream code and prose are not vendored.',
      honeypots,
    },
    aiHoneypot: {
      feedUrl: URLS.aiHoneypotFeed,
      homeUrl: 'https://ai-honeypot.reworr.com/',
      note: 'Titles, dates and short summaries from the public Atom feed; detection pages stay upstream.',
      detections,
    },
    offensiveAgency: {
      apiBase: 'https://www.offensive.agency/api/v1',
      docsUrl: 'https://www.offensive.agency/api',
      attribution: 'Data by ONYPHE (https://www.onyphe.io), published by offensive.agency.',
      endpoints: offensiveAgency,
    },
    scanmalware: {
      apiBase: 'https://scanmalware.com/api/v1',
      docsUrl: 'https://scanmalware.com/api-docs',
      version: scanmalware.version,
      endpoints: scanmalware.endpoints,
      features: scanmalware.features,
    },
    vulnlookup: {
      baseUrl: 'https://vulnlookup.ndaal.eu',
      openapiUrl: URLS.vulnlookupOpenapi,
      note: 'HTML/htmx dashboards; no JSON API. Dashboard slugs from the instance OpenAPI spec.',
      dashboards: vulnlookupDashboards,
    },
    offensiveAiIntel: {
      sections: parseOffensiveAiIntelSections(oaiHtml),
      articles: oaiArticles,
    },
    artexSh: {
      // Curated from the REA capture of 2026-12-07 (ev_c9057246…); the page is a
      // 1.3 MB Next.js RSC payload with no JSON API, so counts are recorded
      // as-of-capture facts with deep links rather than scraped numbers.
      asOf: '2026-12-07',
      stats: [
        { label: 'Tracked public forks/copies', value: '762' },
        { label: 'Lines of code in v0.3.25', value: '173,504' },
        { label: 'Baidu Agent+ score', value: '67.83' },
        { label: 'TSecBench score', value: '89.78' },
      ],
      links: [
        { name: 'Forks', url: 'https://www.artex.sh/forks' },
        { name: 'Benchmarks', url: 'https://www.artex.sh/benchmarks' },
        { name: 'How ARTEX works', url: 'https://www.artex.sh/compare' },
      ],
    },
    osintLink,
    maxintel,
    aitmpl: { components: aitmplComponents },
    hackllm: {
      note: 'Page links only. Jailbreak prompt bodies are not mirrored.',
      pages: [
        { name: 'Jailbreaks', url: 'https://www.hackllm.biz/jailbreaks' },
        { name: 'Free LLMs', url: 'https://www.hackllm.biz/freellm' },
        { name: 'Uncensored models', url: 'https://www.hackllm.biz/uncensored' },
        { name: 'NSFW', url: 'https://www.hackllm.biz/nsfw' },
        { name: 'FAQ', url: 'https://www.hackllm.biz/faq' },
      ],
    },
  };
}

async function main() {
  const index = await buildReconSources();
  writeJsonIfChanged(OUT, index);
  console.log('[recon-sources]', JSON.stringify(index.counts));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
