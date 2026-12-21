#!/usr/bin/env node
/**
 * Metadata-only mirror of the 1200km / AdversaryGraph / Threat Matrix public
 * surfaces into public/data/adversarygraph/.
 *
 * LICENCE BOUNDARY:
 *   - github.com/anpa1200/anpa1200.github.io publishes NO reuse licence
 *     (GitHub API reports license: null) — all rights reserved by default.
 *   - AdversaryGraph itself carries the "AdversaryGraph Personal Use License";
 *     organisational/commercial/government use requires written approval.
 *   - So nothing is vendored here except factual metadata: product versions,
 *     capability names, counts, link labels and short factual descriptions,
 *     always with a deep link to the canonical upstream page. No upstream
 *     code, CSS, images, article bodies, screenshots or JS bundle is copied.
 *
 * Public inputs (all static, no auth, no private API):
 *   - https://1200km.com/data/site-facts.json     lifecycle/version facts
 *   - https://raw.githubusercontent.com/anpa1200/anpa1200.github.io/main/
 *       threat-matrix/platform-capabilities.json  public/self-hosted capabilities
 *   - https://1200km.com/cti.html                 research / docs / repos / guides index
 *   - https://1200km.com/adversarygraph/          product landing page (text facts)
 *   - https://1200km.com/threat-matrix/           public ATT&CK workspace (metadata only)
 *
 * Offline rebuild:  node scripts/sync-adversarygraph.mjs --source <dir>
 *   <dir> must contain site-facts.json, platform-capabilities.json and cti.html
 * Default:          node scripts/sync-adversarygraph.mjs
 */
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve as resolvePath } from 'node:path';
import { fileURLToPath } from 'node:url';
import { writeJsonIfChanged } from './lib/write-if-changed.mjs';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const OUT = join(ROOT, 'public', 'data', 'adversarygraph', 'index.json');
const SITE = 'https://1200km.com';
const UA = 'Mozilla/5.0 (compatible; pranithjain-sync/1.0; +https://pranithjain.qzz.io)';
const RAW = 'https://raw.githubusercontent.com/anpa1200/anpa1200.github.io/main';

const argValue = (flag) => {
  const i = process.argv.indexOf(flag);
  return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : null;
};
const SOURCE_DIR = argValue('--source');

async function fetchText(name, url) {
  if (SOURCE_DIR) {
    const p = join(resolvePath(SOURCE_DIR), name);
    if (!existsSync(p)) throw new Error(`missing local source file: ${p}`);
    return readFileSync(p, 'utf8');
  }
  const res = await fetch(url, {
    headers: { 'user-agent': UA, accept: '*/*' },
    signal: AbortSignal.timeout(30_000),
  });
  if (!res.ok) throw new Error(`fetch failed: ${url} -> ${res.status} ${res.statusText}`);
  return await res.text();
}

const decodeEntities = (s) =>
  String(s ?? '')
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(parseInt(d, 10)))
    .replace(/&(amp|lt|gt|quot|apos|nbsp);/gi, (m) =>
      ({ '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&apos;': "'", '&nbsp;': ' ' })[
        m.toLowerCase()
      ] ?? m
    );

const clean = (s) => decodeEntities(String(s ?? '').replace(/<[^>]*>/g, ' ')).replace(/\s+/g, ' ').trim();
const clip = (s, n = 500) => (String(s ?? '').length > n ? `${String(s).slice(0, n - 1)}…` : String(s ?? '').trim());

function resolveUrl(href, base = `${SITE}/cti.html`) {
  const raw = decodeEntities(href).trim();
  if (!raw) return '';
  try {
    return new URL(raw, base).href;
  } catch {
    return raw;
  }
}

function parseLinks(block) {
  const links = [];
  for (const m of String(block ?? '').matchAll(/<a\b([^>]*)>([\s\S]*?)<\/a>/gi)) {
    const attrs = m[1];
    const href = (/\bhref="([^"]*)"/i.exec(attrs) || [])[1];
    if (!href) continue;
    links.push({
      label: clip(clean(m[2]), 120),
      url: resolveUrl(href),
      primary: /doc-primary/i.test(attrs),
    });
  }
  return links;
}

/** The 11 "evidence-backed starting points" cards. Pure. */
export function parseResearch(html) {
  const blockMatch = /<div class="selected-research-grid">([\s\S]*?)<\/div>\s*<\/section>/.exec(html);
  const block = blockMatch ? blockMatch[1] : html;
  const out = [];
  for (const m of block.matchAll(/<article class="doc-card">([\s\S]*?)<\/article>/gi)) {
    const body = m[1];
    const h3 = /<h3\b[^>]*id="([^"]*)"[^>]*>([\s\S]*?)<\/h3>/i.exec(body);
    const title = h3 ? clean(h3[2]) : '';
    if (!title) continue;
    const questionRaw = clean((/<p class="research-question">([\s\S]*?)<\/p>/i.exec(body) || [])[1] || '');
    const question = questionRaw.replace(/^Question:\s*/i, '');
    const facts = {};
    const dl = /<dl class="research-facts">([\s\S]*?)<\/dl>/i.exec(body);
    if (dl) {
      for (const row of dl[1].matchAll(/<dt>([\s\S]*?)<\/dt>\s*<dd>([\s\S]*?)<\/dd>/gi)) {
        facts[clean(row[1])] = clip(clean(row[2]), 420);
      }
    }
    const linkBlock = /<div class="doc-card-links">([\s\S]*?)<\/div>/i.exec(body);
    out.push({
      id: h3[1],
      title,
      url: `${SITE}/cti.html#${h3[1]}`,
      question,
      facts,
      links: linkBlock ? parseLinks(linkBlock[1]) : [],
    });
  }
  return out;
}

/** Documentation-site cards. Pure. */
export function parseDocSites(html) {
  const section = /<section class="lab-group" id="docusaurus-sites">([\s\S]*?)<\/section>/i.exec(html);
  if (!section) return [];
  const out = [];
  const block = section[1];
  const starts = [...block.matchAll(/<div class="doc-card">/gi)].map((m) => m.index ?? 0);
  for (let i = 0; i < starts.length; i += 1) {
    const body = block.slice(starts[i], starts[i + 1] ?? block.length);
    const title = clean((/<p class="doc-card-title">([\s\S]*?)<\/p>/i.exec(body) || [])[1] || '');
    if (!title) continue;
    out.push({
      eyebrow: clean((/<p class="doc-card-eyebrow">([\s\S]*?)<\/p>/i.exec(body) || [])[1] || ''),
      title,
      description: clip(clean((/<p class="doc-card-desc">([\s\S]*?)<\/p>/i.exec(body) || [])[1] || ''), 420),
      links: parseLinks((/<div class="doc-card-links">([\s\S]*?)<\/div>/i.exec(body) || [])[1] || ''),
    });
  }
  return out;
}

/** GitHub repository rows. Pure. */
export function parseRepos(html) {
  const section = /<section class="lab-group" id="git-repos">([\s\S]*?)<\/section>/i.exec(html);
  if (!section) return [];
  const out = [];
  const block = section[1];
  const starts = [...block.matchAll(/<div class="lab-row">/gi)].map((m) => m.index ?? 0);
  for (let i = 0; i < starts.length; i += 1) {
    const body = block.slice(starts[i], starts[i + 1] ?? block.length);
    const nameBlock = /<span class="lab-name">([\s\S]*?)<\/span>/i.exec(body);
    if (!nameBlock) continue;
    const anchor = /<a\b([^>]*)>([\s\S]*?)<\/a>/i.exec(nameBlock[1]);
    const name = clean(anchor ? anchor[2] : nameBlock[1]);
    if (!name) continue;
    const links = parseLinks((/<div class="lab-links">([\s\S]*?)<\/div>/i.exec(body) || [])[1] || '');
    const href = anchor ? ((/\bhref="([^"]*)"/i.exec(anchor[1]) || [])[1] || '') : '';
    const fallbackUrl = links.find((l) => l.url.includes('github.com'))?.url || links[0]?.url || '';
    const tags = [...body.matchAll(/<span class="chip[^"]*">([\s\S]*?)<\/span>/gi)].map((c) => clean(c[1])).filter(Boolean);
    out.push({
      name,
      url: resolveUrl(href || fallbackUrl),
      private: /class="lab-private"/i.test(body),
      description: clip(clean((/<p class="lab-desc">([\s\S]*?)<\/p>/i.exec(body) || [])[1] || ''), 420),
      tags,
      links,
    });
  }
  return out;
}

/** Guide/article lists grouped by section heading. Pure. */
export function parseGuides(html) {
  const out = [];
  const sectionRe = /<section class="lab-group"[^>]*>([\s\S]*?)<\/section>/gi;
  for (const sm of String(html).matchAll(sectionRe)) {
    const sectionBody = sm[1];
    const heading = clean((/<h2 class="group-title"[^>]*>([\s\S]*?)<\/h2>/i.exec(sectionBody) || [])[1] || '');
    if (!heading) continue;
    if (!/<div class="guide-item">/i.test(sectionBody)) continue;
    for (const gm of sectionBody.matchAll(/<div class="guide-item">([\s\S]*?)<\/div>\s*<\/div>/gi)) {
      const body = gm[0];
      const titleLink = /<a class="guide-title"\s+href="([^"]*)">([\s\S]*?)<\/a>/i.exec(body);
      if (!titleLink) continue;
      const tags = [...body.matchAll(/<span class="guide-tag[^"]*">([\s\S]*?)<\/span>/gi)].map((t) => clean(t[1])).filter(Boolean);
      out.push({
        section: heading,
        title: clean(titleLink[2]),
        url: resolveUrl(titleLink[1]),
        description: clip(clean((/<p class="guide-desc">([\s\S]*?)<\/p>/i.exec(body) || [])[1] || ''), 420),
        tags,
      });
    }
  }
  return out;
}

/** Compose the index from the raw public files. Pure. */
export function buildDataset({ siteFactsJson, capabilitiesJson, ctiHtml }) {
  const factsFile = JSON.parse(siteFactsJson);
  const facts = factsFile.facts || {};
  const fact = (k) => facts[k]?.value;
  const capabilities = JSON.parse(capabilitiesJson);

  const location = fact('identity.location');
  const license = fact('adversarygraph.license') || {};
  const workspace = fact('products.public_attack_workspace') || {};

  const research = parseResearch(ctiHtml);
  const docs = parseDocSites(ctiHtml);
  const repos = parseRepos(ctiHtml);
  const guides = parseGuides(ctiHtml);

  return {
    generatedAt: new Date().toISOString(),
    upstream: {
      site: SITE,
      siteRepo: 'https://github.com/anpa1200/anpa1200.github.io',
      siteLicense:
        'No reuse licence (all rights reserved) — factual metadata and deep links only; no upstream code, CSS, prose bodies or images are vendored.',
      adversaryGraphRepo: fact('adversarygraph.repository_url') || 'https://github.com/anpa1200/adversarygraph',
      adversaryGraphLicense: `${license.name || 'AdversaryGraph Personal Use License'}${license.url ? ` — ${license.url}` : ''}`,
      docsUrl: fact('adversarygraph.documentation_url') || `${SITE}/adversarygraph-docs/`,
      threatMatrixUrl: workspace.canonical_url || `${SITE}/threat-matrix/`,
      ctiUrl: `${SITE}/cti.html`,
    },
    site: {
      name: fact('site.name') || '1200km Security Research',
      description: fact('site.description') || '',
      author: fact('identity.person_name') || 'Andrey Pautov',
      jobTitle: fact('identity.job_title') || '',
      employer: fact('identity.employer') || '',
      location: location ? [location.locality, location.country].filter(Boolean).join(', ') : '',
    },
    adversarygraph: {
      name: fact('adversarygraph.product_name') || 'AdversaryGraph',
      latestRelease: fact('adversarygraph.development_version') || fact('adversarygraph.stable_release') || null,
      latestReleaseTag: fact('adversarygraph.latest_release_tag') || null,
      releasePublishedAt: fact('adversarygraph.release_published_at') || null,
      operatingSystem: fact('adversarygraph.operating_system') || 'Self-hosted / Web / Docker',
      repositoryUrl: fact('adversarygraph.repository_url') || 'https://github.com/anpa1200/adversarygraph',
      documentationUrl: fact('adversarygraph.documentation_url') || `${SITE}/adversarygraph-docs/`,
      license,
      capabilities: {
        version: capabilities.version || null,
        publicWeb: Array.isArray(capabilities.public_web) ? capabilities.public_web : [],
        selfHostedDocker: Array.isArray(capabilities.self_hosted_docker) ? capabilities.self_hosted_docker : [],
        links: capabilities.links || {},
      },
      boundary:
        'The public website exposes a read-only browser workspace. Authenticated workflows, malware upload, attack execution, private IOC queries, RAG/MCP access and SIEM forwarding belong inside an operator-controlled deployment.',
    },
    threatMatrix: {
      name: workspace.name || 'Threat Matrix',
      alias: workspace.relationship ? 'AdversaryGraph Light' : 'AdversaryGraph Light',
      url: workspace.canonical_url || `${SITE}/threat-matrix/`,
      relationship: workspace.relationship || '',
      supersededAliases: workspace.superseded_aliases || [],
      frameworks: ['Enterprise', 'Mobile', 'ICS', 'ATLAS'],
      techniquePages: fact('content.threat_matrix_technique_pages') ?? null,
      actorPages: fact('content.threat_matrix_actor_pages') ?? null,
      entityPages: fact('content.threat_matrix_entity_pages') ?? null,
      verifiedAt: facts['content.threat_matrix_technique_pages']?.verified_at || null,
      // REA confirmed the workspace loads only local static JSON (no API hop):
      // mitre-data{,-mobile,-ics,-atlas}.json, defense/<bucket>.json, demo-data/*.
      dataModel: 'static browser JSON (no server API, no runtime upstream hop)',
    },
    portfolio: Array.isArray(fact('products.portfolio_registry')) ? fact('products.portfolio_registry') : [],
    research,
    docs,
    repos,
    guides,
    counts: {
      research: research.length,
      docs: docs.length,
      repos: repos.length,
      guides: guides.length,
    },
  };
}

async function main() {
  const [siteFactsJson, capabilitiesJson, ctiHtml] = await Promise.all([
    fetchText('site-facts.json', `${SITE}/data/site-facts.json`),
    fetchText('platform-capabilities.json', `${RAW}/threat-matrix/platform-capabilities.json`),
    fetchText('cti.html', `${SITE}/cti.html`),
  ]);
  const data = buildDataset({ siteFactsJson, capabilitiesJson, ctiHtml });
  writeJsonIfChanged(OUT, data);
  console.log(
    `  adversarygraph: ${data.counts.research} research, ${data.counts.docs} docs, ` +
      `${data.counts.repos} repos, ${data.counts.guides} guides; AG ${data.adversarygraph.latestRelease}`
  );
}

if (process.argv[1]?.endsWith('sync-adversarygraph.mjs')) {
  main().catch((e) => {
    console.error(e);
    process.exit(1);
  });
}
