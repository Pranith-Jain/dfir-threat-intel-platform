#!/usr/bin/env node
/**
 * Generate the social OG cards (1200×630) for the branded surfaces. The worker
 * swaps the og:image / twitter:image meta per route (worker/og-rewriter.ts):
 *
 *   /            → public/og-image.png        (home · brand indigo)
 *   /dfir        → public/og-dfir.png         (CRUCIBLE · brand indigo)
 *   /threatintel → public/og-threatintel.png  (PANOPTICON · rose)
 *   /radar       → public/og-scout.png        (SCOUT · sky)
 *   /threatnexus → public/og-argus.png        (ARGUS · brand indigo)
 *
 * Cards are built from config here (no hand-edited SVG sources) so they stay
 * consistent with the LinkedIn cover (docs/linkedin-cover-*) and the live OG
 * raster pipeline: same dark slate fill, flat accent discs, scan-ring motif,
 * left accent bar, and the brand Hanken Grotesk font embedded via resvg-wasm.
 *
 * DESIGN RULE — flat fills only, no smooth gradients / radial glows / tiled
 * patterns. Smooth colour transitions are high-entropy and blow up the PNG
 * file size (measured 170KB → 43KB at 800px, 274KB → 66KB at 1200px after
 * flattening). Social crawlers fetch the card over the network; a small file
 * loads fast, never hits platform image-size ceilings, and renders reliably.
 *
 * Run: node scripts/generate-og-png.mjs
 */
import { initWasm, Resvg } from '@resvg/resvg-wasm';
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

const CARDS = [
  {
    slug: 'og-image',
    label: 'home',
    accent: '#2c3ee5', accent2: '#5a78f2', accentText: '#a1b6fb',
    eyebrow: 'DFIR TOOLS · LIVE THREAT INTEL · OSINT',
    headline: ['Browser-side DFIR tooling &', 'a live threat-intel platform'],
    accentFrom: 1,
    features: '90+ DFIR tools · 145+ intel feeds · edge-hosted · no signup',
    stats: [['90+', 'tools'], ['145+', 'feeds'], ['free', 'no signup']],
    footer: 'pranithjain.qzz.io  ·  CRUCIBLE  ·  PANOPTICON',
  },
  {
    slug: 'og-dfir',
    label: 'CRUCIBLE (/dfir)',
    accent: '#2c3ee5', accent2: '#5a78f2', accentText: '#a1b6fb',
    eyebrow: 'CRUCIBLE · DFIR TOOLKIT',
    headline: ['90+ DFIR tools that run', 'entirely in your browser'],
    accentFrom: 1,
    features: 'IOC checker · phishing analysis · CVE triage · rule conversion',
    stats: [['90+', 'tools'], ['11', 'categories'], ['100%', 'client-side']],
    footer: 'pranithjain.qzz.io/dfir  ·  no data leaves your machine',
  },
  {
    slug: 'og-threatintel',
    label: 'PANOPTICON (/threatintel)',
    accent: '#2c3ee5', accent2: '#5a78f2', accentText: '#a1b6fb',
    eyebrow: 'PANOPTICON · THREAT INTEL PLATFORM',
    headline: ['Live intelligence from', '145+ public feeds'],
    accentFrom: 1,
    features: 'Ransomware leaks · CVE × CISA KEV · IOC correlation · dark web',
    stats: [['145+', 'feeds'], ['24/7', 'live'], ['free', 'no login']],
    footer: 'pranithjain.qzz.io/threatintel  ·  edge-hosted',
  },
  {
    slug: 'og-scout',
    label: 'SCOUT (/radar)',
    accent: '#0ea5e9', accent2: '#38bdf8', accentText: '#bae6fd',
    eyebrow: 'SCOUT · RECON SCANNER',
    headline: ['Deep crawl, JS analysis,', 'secret detection & scoring'],
    accentFrom: 1,
    features: 'Multi-page crawl · API discovery · domain enumeration',
    stats: [['30+', 'checks'], ['50-page', 'crawl'], ['free', 'edge-hosted']],
    footer: 'pranithjain.qzz.io/radar  ·  no signup',
  },
  {
    slug: 'og-argus',
    label: 'ARGUS (/threatnexus)',
    accent: '#2c3ee5', accent2: '#5a78f2', accentText: '#a1b6fb',
    eyebrow: 'ARGUS · THREAT NEXUS',
    headline: ['Nation-state threat intel', 'with 3D globe visualization'],
    accentFrom: 1,
    features: 'Actor dossiers · relationship graphs · live feeds',
    stats: [['6', 'views'], ['APT', 'data'], ['interactive', 'visual']],
    footer: 'pranithjain.qzz.io/threatnexus  ·  standalone',
  },

  // ── Portfolio & main pages ─────────────────────────────────────────────
  // Each main page gets its own colour, eyebrow, copy and pill instead of a
  // generic "SECURITY TOOLS" page card.
  {
    slug: 'og-about',
    label: 'About (/about)',
    pill: 'ABOUT',
    accent: '#0d9488', accent2: '#2dd4bf', accentText: '#99f6e4',
    eyebrow: 'ABOUT · PRANITH JAIN',
    headline: ['Security engineer building', 'defensive tooling & CTI'],
    accentFrom: 1,
    features: 'DFIR · threat intelligence · detection engineering · cloud security',
    stats: [['DFIR', 'forensics'], ['CTI', 'intelligence'], ['SOC', 'detection']],
    footer: 'pranithjain.qzz.io/about  ·  background & focus',
  },
  {
    slug: 'og-skills',
    label: 'Skills (/skills)',
    pill: 'SKILLS',
    accent: '#7c3aed', accent2: '#a78bfa', accentText: '#ddd6fe',
    eyebrow: 'SKILLS · CAPABILITIES',
    headline: ['DFIR, threat intel and', 'detection engineering'],
    accentFrom: 1,
    features: 'Forensics · intel · cloud & appsec · security automation',
    stats: [['DFIR', 'forensics'], ['CTI', 'intel'], ['CLOUD', 'security']],
    footer: 'pranithjain.qzz.io/skills  ·  capabilities',
  },
  {
    slug: 'og-experience',
    label: 'Experience (/experience)',
    pill: 'CAREER',
    accent: '#d97706', accent2: '#fbbf24', accentText: '#fde68a',
    eyebrow: 'EXPERIENCE · CAREER',
    headline: ['Roles in security', 'engineering and DFIR'],
    accentFrom: 1,
    features: 'Security engineering · DFIR · threat intelligence · cloud',
    stats: [['ROLES', 'history'], ['DFIR', 'focus'], ['CTI', 'focus']],
    footer: 'pranithjain.qzz.io/experience  ·  work history',
  },
  {
    slug: 'og-projects',
    label: 'Projects (/projects)',
    pill: 'PROJECTS',
    accent: '#e11d48', accent2: '#fb7185', accentText: '#fecdd3',
    eyebrow: 'PROJECTS · CASE STUDIES',
    headline: ['Security projects &', 'case studies'],
    accentFrom: 1,
    features: 'Detection tooling · threat-intel platforms · DFIR utilities',
    stats: [['90+', 'tools'], ['145+', 'feeds'], ['EDGE', 'deployed']],
    footer: 'pranithjain.qzz.io/projects  ·  selected work',
  },
  {
    slug: 'og-blog',
    label: 'Blog (/blog)',
    pill: 'BLOG',
    accent: '#0284c7', accent2: '#38bdf8', accentText: '#bae6fd',
    eyebrow: 'BLOG · FIELD NOTES',
    headline: ['Writing on threat intel,', 'DFIR & detection'],
    accentFrom: 1,
    features: 'Field notes · deep dives · vulnerability analysis · detection',
    stats: [['CTI', 'research'], ['DFIR', 'writeups'], ['DET', 'deep dives']],
    footer: 'pranithjain.qzz.io/blog  ·  security writing',
  },
  {
    slug: 'og-daily-briefs',
    label: 'Daily Briefs (/daily-briefs)',
    pill: 'DAILY',
    accent: '#ea580c', accent2: '#fb923c', accentText: '#fed7aa',
    eyebrow: 'DAILY BRIEFS · OPEN-SOURCE INTEL',
    headline: ['Daily intelligence', 'briefings & assessments'],
    accentFrom: 1,
    features: 'Cyber · deepfake · disaster · maritime · water · refrigeration OT',
    stats: [['6', 'brief types'], ['DAILY', 'cadence'], ['AI', 'assessments']],
    footer: 'pranithjain.qzz.io/daily-briefs  ·  six daily briefs',
  },
  {
    slug: 'og-mcp',
    label: 'MCP server (/mcp)',
    pill: 'MCP',
    accent: '#0891b2', accent2: '#22d3ee', accentText: '#a5f3fc',
    eyebrow: 'MCP · MODEL CONTEXT PROTOCOL',
    headline: ['504 tools on one', 'MCP endpoint'],
    accentFrom: 1,
    features: 'IOC · CVE · actor · STIX · SI · threat-intel · OSINT · DFIR tools',
    stats: [['504', 'tools'], ['1', 'endpoint'], ['JSON', 'RPC']],
    footer: 'pranithjain.qzz.io/mcp  ·  connect an AI client',
  },
  {
    slug: 'og-status',
    label: 'Status (/status)',
    pill: 'STATUS',
    accent: '#059669', accent2: '#34d399', accentText: '#a7f3d0',
    eyebrow: 'STATUS · PLATFORM HEALTH',
    headline: ['Live status of the', 'threat-intel platform'],
    accentFrom: 1,
    features: 'Feed health · data freshness · source reliability · incidents',
    stats: [['30+', 'feeds'], ['24/7', 'monitored'], ['EDGE', 'hosted']],
    footer: 'pranithjain.qzz.io/status  ·  live health',
  },
  {
    slug: 'og-cve-kev',
    label: 'CVE & KEV Catalog (/threat-intel)',
    accent: '#be123c', accent2: '#fb7185', accentText: '#fecdd3',
    eyebrow: 'CVE & KEV CATALOG · THREAT INTEL',
    headline: ['CVE, KEV and IOC', 'families with sector briefs'],
    accentFrom: 1,
    features: 'NVD · CISA KEV · EPSS · Daily-Hunt IOC families',
    stats: [['CVEs', 'tracked'], ['KEV', 'catalog'], ['IOCs', 'families']],
    footer: 'pranithjain.qzz.io/threat-intel  ·  vulnerability intel',
  },
];

function buildSvg(c) {
  const pillLabel = c.pill ?? 'LIVE';
  const pillW = Math.max(104, 44 + pillLabel.length * 10);
  const pillX = 1120 - pillW;
  const lh = c.headline.length >= 3 ? 62 : 70;
  const hSize = c.headline.length >= 3 ? 50 : 58;
  const y0 = c.headline.length >= 3 ? 268 : 286;
  const headline = c.headline
    .map((line, i) => {
      const fill = i >= c.accentFrom ? c.accentText : '#ffffff';
      return `<text x="80" y="${y0 + i * lh}" font-size="${hSize}" font-weight="800" letter-spacing="0.3" fill="${fill}">${esc(line)}</text>`;
    })
    .join('\n  ');
  const stats = c.stats
    .map(([num, lbl], i) => {
      const x = 80 + i * 250;
      return `<text x="${x}" y="528" font-size="42" font-weight="800" fill="${c.accentText}">${esc(num)}</text>
  <text x="${x}" y="556" font-size="15" font-weight="600" letter-spacing="2" fill="#94a3b8">${esc(lbl.toUpperCase())}</text>`;
    })
    .join('\n  ');

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" font-family="'Hanken Grotesk', system-ui, sans-serif">
  <!-- Flat: solid bg + accent discs. No gradients/glow/grid — they multiply
       PNG file size (see generate-og-png.mjs header). -->
  <rect width="1200" height="630" fill="#0b1120"/>

  <!-- flat accent glow substitute (top-right) -->
  <circle cx="962" cy="156" r="300" fill="${c.accent}" opacity="0.10"/>

  <!-- scan-ring motif (right) -->
  <g stroke="${c.accent2}" fill="none">
    <circle cx="1040" cy="300" r="74" stroke-opacity="0.16" stroke-width="1.5"/>
    <circle cx="1040" cy="300" r="130" stroke-opacity="0.10" stroke-width="1.5"/>
    <circle cx="1040" cy="300" r="188" stroke-opacity="0.05" stroke-width="1.5"/>
  </g>
  <circle cx="1040" cy="300" r="5" fill="${c.accent2}"/>
  <circle cx="1095" cy="252" r="4" fill="#fbbf24"/>
  <circle cx="962" cy="356" r="4" fill="#38bdf8"/>

  <rect x="0" y="0" width="8" height="630" fill="${c.accent}"/>

  <!-- header: brand mark + name -->
  <rect x="80" y="64" width="56" height="56" rx="13" fill="${c.accent}"/>
  <text x="108" y="102" text-anchor="middle" font-size="24" font-weight="800" fill="#ffffff">PJ</text>
  <text x="152" y="92" font-size="27" font-weight="800" letter-spacing="0.5" fill="#ffffff">pranithjain.qzz.io</text>
  <text x="153" y="116" font-size="13" font-weight="700" letter-spacing="3" fill="${c.accentText}">BUILT ON CLOUDFLARE WORKERS</text>

  <!-- status pill (top-right). Label is card-specific so About/Skills/Status
       cards do not claim to be a live feed. -->
  <g>
    <rect x="${pillX}" y="66" width="${pillW}" height="36" rx="18" fill="#34d399" fill-opacity="0.12" stroke="#34d399" stroke-opacity="0.45" stroke-width="1.5"/>
    <circle cx="${pillX + 24}" cy="84" r="5.5" fill="#34d399"/>
    <circle cx="${pillX + 24}" cy="84" r="9" fill="none" stroke="#34d399" stroke-opacity="0.35" stroke-width="1.5"/>
    <text x="${pillX + 40}" y="90" font-size="15" font-weight="800" letter-spacing="2" fill="#6ee7b7">${esc(pillLabel)}</text>
  </g>

  <!-- section eyebrow -->
  <text x="80" y="208" font-size="18" font-weight="800" letter-spacing="4" fill="${c.accentText}">${esc(c.eyebrow)}</text>

  <!-- headline -->
  ${headline}

  <!-- features -->
  <text x="80" y="${y0 + c.headline.length * lh + 22}" font-size="22" font-weight="400" fill="#cbd5e1">${esc(c.features)}</text>

  <!-- divider -->
  <rect x="80" y="486" width="120" height="4" rx="2" fill="${c.accent2}"/>

  <!-- stats -->
  ${stats}

  <!-- footer -->
  <text x="80" y="600" font-size="20" font-weight="700" letter-spacing="0.5" fill="#94a3b8"><tspan fill="${c.accentText}" font-weight="800">${esc(c.footer)}</tspan></text>
</svg>`;
}

await initWasm(readFileSync(join(root, 'node_modules/@resvg/resvg-wasm/index_bg.wasm')));
const fontBuffers = [
  readFileSync(join(root, 'public/og/hanken-700.ttf')),
  readFileSync(join(root, 'public/og/hanken-400.ttf')),
];

for (const c of CARDS) {
  const svg = buildSvg(c);
  writeFileSync(join(root, `public/${c.slug}.svg`), svg);
  const resvg = new Resvg(svg, {
    fitTo: { mode: 'width', value: 1200 },
    font: { fontBuffers, defaultFontFamily: 'Hanken Grotesk', loadSystemFonts: true },
    background: '#0b1120',
  });
  const png = resvg.render().asPng();
  writeFileSync(join(root, `public/${c.slug}.png`), png);
  console.log(`✓ ${c.slug}.png (${(png.length / 1024).toFixed(1)} KB) · ${c.label}`);
}
