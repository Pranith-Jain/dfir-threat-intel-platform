/**
 * Dynamic OG card generator for blog posts and briefings.
 *
 * Produces the SVG for a 1200×630 social preview card. NOTE: X (Twitter) and
 * LinkedIn do NOT render an `og:image` that points at SVG — `og-raster.ts`
 * rasterises this to PNG before it is served (`og-route.ts`) or uploaded as
 * post media. Keep the markup strict/well-formed: resvg's XML parser is far
 * less forgiving than a browser's.
 *
 * DESIGN RULE — flat fills only, no smooth gradients / radial glows / tiled
 * patterns. Smooth colour transitions are high-entropy and blow up the PNG
 * file size (measured 215KB → 66KB for the same 1200×630 card once flattened).
 * Social crawlers fetch the card over the network; a small file loads fast
 * and never hits platform image-size ceilings. Flat accent circles + thin
 * stroked rings keep the navy brand look without the entropy.
 *
 * Consumed by: og-route.ts (HTTP card) and og-data.ts (data → OgImageData).
 */

const WIDTH = 1200;
const HEIGHT = 630;

/** Escape XML special chars for safe SVG text embedding. */
function esc(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

/** Truncate text to fit roughly within maxWidth pixels at a given fontSize. */
function truncate(text: string, maxChars: number): string {
  if (text.length <= maxChars) return text;
  return text.slice(0, maxChars - 1).trimEnd() + '…';
}

/** Split a long title into two lines at the nearest word boundary. */
function wrapTitle(title: string, maxCharsPerLine: number): string[] {
  if (title.length <= maxCharsPerLine) return [title];
  const words = title.split(' ');
  const lines: string[] = [];
  let current = '';
  for (const word of words) {
    if (current.length + word.length + 1 > maxCharsPerLine && current.length > 0) {
      lines.push(current);
      current = word;
    } else {
      current = current ? `${current} ${word}` : word;
    }
  }
  if (current) lines.push(current);
  return lines.slice(0, 3); // Max 3 lines
}

/**
 * Briefing "data viz" stats rendered as a chip row on the card. All optional —
 * a stat is only drawn when its value is a positive number, so a sparse
 * briefing simply shows fewer chips. `critical` is highlighted in rose.
 */
interface OgStats {
  findings?: number;
  cves?: number;
  critical?: number;
  high?: number;
  /** Extra shareable metrics surfaced for briefing cards. */
  iocs?: number;
  kevs?: number;
  ransomware?: number;
}

export interface OgImageData {
  title: string;
  subtitle: string;
  type: 'blog' | 'briefing' | 'research' | 'page' | 'default';
  date?: string;
  tags?: string[];
  /** Briefing-only stats strip. When present (and type==='briefing'), the
   *  stats row replaces the generic tag row in the same vertical slot. */
  stats?: OgStats;
  /** Optional override for the top type badge (defaults to the per-type label).
   *  Page cards use this to show a section-aware badge like "DFIR TOOLKIT". */
  badge?: string;
  /** Optional override for the footer product family (defaults to per-type).
   *  Page cards use this to brand the card with the right product surface. */
  product?: string;
}

/** Render the briefing stats strip (numbers + labels) into the y≈470 band that
 *  otherwise holds the tag chips. Returns '' when there are no positive stats.
 *
 *  Priority order (most shareable first, capped at 4 cells): critical,
 *  ransomware victims, IOCs, KEVs, then CVEs/high/findings as fillers. This
 *  makes a daily card lead with "12 CRITICAL · 8 victims · 1,482 IOCs" rather
 *  than the generic findings count. */
function renderStats(stats: OgStats, accentSecondary: string): string {
  const all: Array<{ value: number; label: string; color: string; priority: number }> = [];
  const push = (value: number | undefined, label: string, color: string, priority: number) => {
    if (value && value > 0) all.push({ value, label, color, priority });
  };
  push(stats.critical, 'CRITICAL', '#fb7185', 0);
  push(stats.ransomware, 'VICTIMS', '#f43f5e', 1);
  push(stats.iocs, 'IOCs', accentSecondary, 2);
  push(stats.kevs, 'KEVs', accentSecondary, 3);
  push(stats.cves, 'CVEs', accentSecondary, 4);
  push(stats.high, 'HIGH', '#fbbf24', 5);
  push(stats.findings, 'FINDINGS', accentSecondary, 6);
  const cells = all.sort((a, b) => a.priority - b.priority).slice(0, 4);
  if (cells.length === 0) return '';
  return cells
    .map((cell, i) => {
      const x = 80 + i * 180;
      return `<text x="${x}" y="492" fill="${cell.color}" font-family="'Hanken Grotesk', 'Inter', sans-serif" font-size="40" font-weight="800">${cell.value.toLocaleString()}</text>
      <text x="${x + 2}" y="514" fill="#64748b" font-family="'SF Mono', monospace" font-size="13" font-weight="600" letter-spacing="2">${esc(cell.label)}</text>`;
    })
    .join('\n      ');
}

/**
 * Generate an SVG OG image.
 *
 * Design: dark gradient background matching the site's brand, bold title,
 * subtitle, type badge, and a subtle grid pattern for visual depth.
 */
export function generateOgSvg(data: OgImageData): string {
  const { title, subtitle, type, date, tags } = data;

  // Brand colors by type
  const accentMap: Record<string, { primary: string; secondary: string; badge: string }> = {
    blog: { primary: '#6366f1', secondary: '#818cf8', badge: '#4f46e5' },
    briefing: { primary: '#2c3ee5', secondary: '#435ef1', badge: '#1e3aaf' },
    research: { primary: '#0ea5e9', secondary: '#38bdf8', badge: '#0284c7' },
    page: { primary: '#2c3ee5', secondary: '#435ef1', badge: '#1e3aaf' },
    default: { primary: '#2c3ee5', secondary: '#435ef1', badge: '#1e3aaf' },
  };
  // `default` is a literal key always present in accentMap; assert it so
  // `accent` is non-undefined (the Record index is element-optional under
  // noUncheckedIndexedAccess).
  const accent = accentMap[type] ?? accentMap.default!;

  // Type label
  const typeLabel: Record<string, string> = {
    blog: 'BLOG POST',
    briefing: 'THREAT BRIEFING',
    research: 'RESEARCH',
    page: 'SECURITY TOOLS',
    default: 'SECURITY TOOLS',
  };

  // Product family shown in the footer brand slot — keeps each dynamic card
  // consistent with the branded surface cards (generate-og-png.mjs). Briefings
  // + research belong to PANOPTICON (the threat-intel platform); blog posts sit
  // under the CRUCIBLE tools brand. Page cards override this per-section via
  // `data.product`. Previously hardcoded to "CRUCIBLE" for every type, which
  // mislabeled every threat briefing.
  const productLabel: Record<string, string> = {
    blog: 'CRUCIBLE',
    briefing: 'PANOPTICON',
    research: 'PANOPTICON',
    page: 'CRUCIBLE',
    default: 'CRUCIBLE',
  };

  // Per-card overrides win over the per-type defaults so page cards can carry a
  // section-aware badge ("DFIR TOOLKIT") and product family ("PANOPTICON").
  const badgeText = data.badge ?? typeLabel[type] ?? 'PRANITH JAIN';
  const productText = data.product ?? productLabel[type] ?? 'CRUCIBLE';

  // Wrap title
  const titleLines = wrapTitle(truncate(title, 80), 38);
  const titleY = titleLines.length === 1 ? 280 : titleLines.length === 2 ? 250 : 230;

  // Build title tspans
  const titleTspans = titleLines
    .map((line, i) => `<tspan x="80" dy="${i === 0 ? 0 : 68}">${esc(line)}</tspan>`)
    .join('\n          ');

  // Briefing stats strip occupies the same vertical slot as the tag chips.
  // When present it takes precedence (the "data viz" the card opts into);
  // blogs and statless briefings fall back to the tag chips.
  const statsRow = type === 'briefing' && data.stats ? renderStats(data.stats, accent.secondary) : '';

  // Tags
  const tagElements = (tags ?? [])
    .slice(0, 4)
    .map(
      (tag, i) =>
        `<rect x="${80 + i * 160}" y="470" rx="14" ry="14" width="148" height="28" fill="${accent.badge}" opacity="0.3"/>
       <text x="${154 + i * 160}" y="490" text-anchor="middle" fill="${accent.secondary}" font-family="monospace" font-size="13" font-weight="500">${esc(truncate(tag, 18))}</text>`
    )
    .join('\n      ');

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${WIDTH} ${HEIGHT}" width="${WIDTH}" height="${HEIGHT}">
  <!-- Flat design: solid bg + flat accent discs. No gradients/glows/patterns —
       they multiply PNG file size (see module header). -->

  <!-- Background -->
  <rect width="${WIDTH}" height="${HEIGHT}" fill="#0b1120"/>

  <!-- Flat accent glow substitute: large soft disc top-right -->
  <circle cx="990" cy="180" r="300" fill="${accent.primary}" opacity="0.10"/>

  <!-- Scan-ring motif -->
  <g stroke="${accent.secondary}" fill="none">
    <circle cx="1010" cy="300" r="110" stroke-opacity="0.20" stroke-width="1.5"/>
    <circle cx="1010" cy="300" r="185" stroke-opacity="0.12" stroke-width="1.5"/>
  </g>
  <circle cx="1010" cy="300" r="6" fill="${accent.secondary}"/>

  <!-- Left accent bar -->
  <rect x="0" y="0" width="6" height="${HEIGHT}" fill="${accent.primary}"/>

  <!-- Type badge -->
  <rect x="80" y="140" rx="4" ry="4" width="${badgeText.length * 13.5 + 24}" height="36" fill="${accent.badge}"/>
  <text x="92" y="165" fill="white" font-family="'SF Mono', 'Fira Code', 'Cascadia Code', monospace" font-size="16" font-weight="700" letter-spacing="2">${esc(badgeText)}</text>

  <!-- Title: one text element, one tspan per wrapped line; the first tspan
       dy=0 anchors at titleY, the rest step down by 68px. -->
  <text x="80" y="${titleY}" fill="white" font-family="'Hanken Grotesk', 'Inter', system-ui, sans-serif" font-size="56" font-weight="800">
    ${titleTspans}
  </text>

  <!-- Subtitle / excerpt -->
  <text fill="#94a3b8" font-family="'Inter', 'Segoe UI', system-ui, -apple-system, sans-serif" font-size="24" font-weight="400">
    <tspan x="80" y="${titleY + titleLines.length * 68 + 30}">${esc(truncate(subtitle, 90))}</tspan>
  </text>

  <!-- Tags / briefing stats -->
  ${statsRow || tagElements}

  <!-- Bottom bar -->
  <rect x="0" y="580" width="${WIDTH}" height="50" fill="#070b1c" opacity="0.6"/>
  <line x1="0" y1="580" x2="${WIDTH}" y2="580" stroke="${accent.primary}" stroke-opacity="0.3" stroke-width="1"/>

  <!-- Author / site -->
  <text x="80" y="612" fill="#64748b" font-family="'SF Mono', 'Fira Code', monospace" font-size="16" font-weight="500">
    pranithjain.qzz.io${date ? ` · ${esc(date)}` : ''}
  </text>

  <!-- Logo mark -->
  <rect x="1060" y="588" rx="6" ry="6" width="36" height="36" fill="${accent.primary}"/>
  <text x="1078" y="614" text-anchor="middle" fill="white" font-family="'Inter', system-ui, sans-serif" font-size="16" font-weight="800">PJ</text>
  <text x="1108" y="612" fill="#64748b" font-family="'SF Mono', 'Fira Code', monospace" font-size="14" font-weight="500">${esc(productText)}</text>
</svg>`;
}

/**
 * Generate an OG image SVG response with proper caching headers.
 */
