/**
 * Darkus — working in-site reimplementation of github.com/Lucksi/Darkus
 * (GPL-3.0, © Luca Garofalo / Lucksi). No upstream code, CSS, images or prose
 * are vendored: the engine definitions, selectors, MD5 blacklist check and
 * report serialisers below are original TypeScript implementing the same
 * documented behaviour (search three onion engines, check the Ahmia banned
 * list, export a result report). Upstream is credited in the UI and docs.
 *
 * RUNTIME BOUNDARY: Cloudflare Workers cannot egress via Tor. Only the
 * clear-web Ahmia surface is proxied live; the three .onion engines and the
 * onion blacklist mirror are `liveOnly` and deep-linked with that rationale.
 * No scan/tasking or mutating upstream endpoint is exposed.
 */

export type DarkusAccess = 'live' | 'live-only';

export interface DarkusEngine {
  id: string;
  name: string;
  kind: 'clearnet' | 'onion';
  access: DarkusAccess;
  description: string;
  url: string;
  searchTemplate: string;
  days: string[];
  selectors: { block: string; title: string; link: string; description: string; timestamp?: string };
  requiresTor: boolean;
  note?: string;
}

export const DARKUS_ENGINES: DarkusEngine[] = [
  {
    id: 'ahmia',
    name: 'Ahmia (clear web)',
    kind: 'clearnet',
    access: 'live',
    description:
      'Public clear-web front end for Ahmia onion search. Read-only GET, proxied live with a short edge cache.',
    url: 'https://ahmia.fi',
    searchTemplate: 'https://ahmia.fi/search/?q={q}&d={d}',
    days: ['1', '7', '30', 'all'],
    selectors: { block: 'li.result', title: 'h4', link: 'a', description: 'p', timestamp: 'span.lastSeen' },
    requiresTor: false,
  },
  {
    id: 'ahmia-onion',
    name: 'Ahmia (onion)',
    kind: 'onion',
    access: 'live-only',
    description: 'Ahmia over a SOCKS Tor circuit, exactly as upstream Darkus does it.',
    url: 'http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion',
    searchTemplate: 'http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/search/?q={q}&d={d}',
    days: ['1', '7', '30', 'all'],
    selectors: { block: 'li.result', title: 'h4', link: 'a', description: 'p', timestamp: 'span.lastSeen' },
    requiresTor: true,
    note: 'Workers cannot open a SOCKS/Tor circuit — open in a local Tor browser.',
  },
  {
    id: 'torch',
    name: 'Torch',
    kind: 'onion',
    access: 'live-only',
    description: 'Torch onion search; upstream also offers a separate image-results view.',
    url: 'http://torchdeedp3i2jigzjdmfpn5ttjhthh5wbmda2rr3jvqjg5p77c54dqd.onion',
    searchTemplate:
      'http://torchdeedp3i2jigzjdmfpn5ttjhthh5wbmda2rr3jvqjg5p77c54dqd.onion/search?query={q}&action=search',
    days: [],
    selectors: { block: 'div.result.mb-3', title: 'h5', link: 'a', description: 'p' },
    requiresTor: true,
    note: 'Workers cannot open a SOCKS/Tor circuit — open in a local Tor browser.',
  },
  {
    id: 'notevil',
    name: 'notevil',
    kind: 'onion',
    access: 'live-only',
    description: 'notevil onion index; upstream reads the third link in each row.',
    url: 'http://notevilmtxf25uw7tskqxj6njlpebyrmlrerfv5hc4tuq7c7hilbyiqd.onion',
    searchTemplate: 'http://notevilmtxf25uw7tskqxj6njlpebyrmlrerfv5hc4tuq7c7hilbyiqd.onion/index.php?q={q}',
    days: [],
    selectors: { block: 'div.row', title: 'a:nth(3)', link: 'a:nth(3)', description: 'span' },
    requiresTor: true,
    note: 'Workers cannot open a SOCKS/Tor circuit — open in a local Tor browser.',
  },
];

export const DARKUS_BLACKLIST = {
  onion: 'http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/blacklist/banned/',
  clearnet: 'https://ahmia.fi/blacklist/banned/',
  algorithm: 'md5-of-url-lowerhex',
  note: 'A banned hit means the URL appears on Ahmia’s list; it is a reputation signal, not a verdict about site safety.',
} as const;

export const DARKUS_COMMANDS = [
  { name: 'Help', detail: 'List available commands.' },
  { name: '<query>', detail: 'Search the selected engine.' },
  { name: 'DB-A', detail: 'Activate the local results database.' },
  { name: 'DB-D', detail: 'Deactivate the local results database.' },
  { name: 'DB-S', detail: 'Show local database status.' },
  { name: '--Check <url>', detail: 'Check whether a URL’s MD5 is on the Ahmia banned list.' },
  { name: 'Darkus-Exit', detail: 'Exit the session.' },
] as const;

export interface DarkusResult {
  title: string;
  url: string;
  description: string;
  timestamp: string | null;
  md5: string;
}

/* ------------------------------------------------------------------ *
 * Small, dependency-free HTML helpers (original implementation).
 * ------------------------------------------------------------------ */

const ENTITIES: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", '#39': "'", nbsp: ' ' };

export function decodeEntities(s: string): string {
  return s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (whole, name: string) => {
    const known = ENTITIES[name.toLowerCase()];
    if (known) return known;
    if (name.startsWith('#x')) return String.fromCodePoint(parseInt(name.slice(2), 16) || 0);
    if (name.startsWith('#')) return String.fromCodePoint(parseInt(name.slice(1), 10) || 0);
    return whole;
  });
}

const stripTags = (s: string): string =>
  decodeEntities(s.replace(/<[^>]*>/g, ''))
    .replace(/\s+/g, ' ')
    .trim();

function classMatches(attr: string, wanted: string): boolean {
  const classes = attr.split(/\s+/).filter(Boolean);
  return wanted
    .split(/[.\s]+/)
    .filter(Boolean)
    .every((c) => classes.includes(c));
}

/** Extract a balanced block list by tag + class (handles nested same-tag nodes). */
export function extractBlocks(html: string, tag: string, className: string): string[] {
  const open = new RegExp(`<${tag}\\b[^>]*class=['"]([^'"]*)['"][^>]*>`, 'gi');
  const out: string[] = [];
  for (const m of html.matchAll(open)) {
    if (!classMatches(m[1] ?? '', className)) continue;
    let depth = 0;
    let i = m.index + m[0].length;
    const openRe = new RegExp(`<${tag}\\b`, 'gi');
    const closeRe = new RegExp(`</${tag}\\s*>`, 'gi');
    openRe.lastIndex = i;
    closeRe.lastIndex = i;
    while (i < html.length) {
      openRe.lastIndex = i;
      closeRe.lastIndex = i;
      const o = openRe.exec(html);
      const c = closeRe.exec(html);
      if (!c) break;
      if (o && o.index < c.index) {
        depth++;
        i = o.index + o[0].length;
      } else {
        if (depth === 0) {
          out.push(html.slice(m.index, c.index + c[0].length));
          break;
        }
        depth--;
        i = c.index + c[0].length;
      }
    }
  }
  return out;
}

function firstTag(html: string, tag: string, className?: string): string | null {
  const re = new RegExp(`<${tag}\\b[^>]*>`, 'gi');
  for (const m of html.matchAll(re)) {
    const tagHtml = m[0];
    if (className) {
      const attr = tagHtml.match(/class=['"]([^'"]*)['"]/i)?.[1] ?? '';
      if (!classMatches(attr, className)) continue;
    }
    const closeIdx = html.indexOf(`</${tag}>`, m.index + m[0].length);
    return html.slice(
      m.index,
      closeIdx >= 0 ? closeIdx + tag.length + 3 : Math.min(html.length, m.index + m[0].length + 2000)
    );
  }
  return null;
}

function hrefOf(tagHtml: string | null): string | null {
  if (!tagHtml) return null;
  const href = tagHtml.match(/\bhref=['"]([^'"]*)['"]/i)?.[1];
  return href ? decodeEntities(href) : null;
}

/** MD5 over UTF-8 — used to match Ahmia's MD5-of-URL banned list. */
export function md5Hex(input: string): string {
  const bytes = new TextEncoder().encode(input);
  const bitLen = bytes.length * 8;
  const size = (((bytes.length + 8) >>> 6) + 1) * 64;
  const buf = new Uint8Array(size);
  buf.set(bytes);
  buf[bytes.length] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(size - 8, bitLen >>> 0, true);
  view.setUint32(size - 4, Math.floor(bitLen / 0x100000000), true);
  const S = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15,
    21,
  ];
  const K = S.map((_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) >>> 0);
  let a0 = 0x67452301,
    b0 = 0xefcdab89,
    c0 = 0x98badcfe,
    d0 = 0x10325476;
  for (let off = 0; off < size; off += 64) {
    const M = Array.from({ length: 16 }, (_, i) => view.getUint32(off + i * 4, true));
    let A = a0,
      B = b0,
      C = c0,
      D = d0;
    for (let i = 0; i < 64; i++) {
      let f: number, g: number;
      if (i < 16) {
        f = (B & C) | (~B & D);
        g = i;
      } else if (i < 32) {
        f = (D & B) | (~D & C);
        g = (5 * i + 1) % 16;
      } else if (i < 48) {
        f = B ^ C ^ D;
        g = (3 * i + 5) % 16;
      } else {
        f = C ^ (B | ~D);
        g = (7 * i) % 16;
      }
      f = (f + A + (K[i] ?? 0) + (M[g] ?? 0)) | 0;
      const s = S[i] ?? 0;
      A = D;
      D = C;
      C = B;
      B = (B + ((f << s) | (f >>> (32 - s)))) | 0;
    }
    a0 = (a0 + A) | 0;
    b0 = (b0 + B) | 0;
    c0 = (c0 + C) | 0;
    d0 = (d0 + D) | 0;
  }
  return [a0, b0, c0, d0]
    .map((word) => [0, 8, 16, 24].map((shift) => ((word >>> shift) & 0xff).toString(16).padStart(2, '0')).join(''))
    .join('');
}

/** Parse a banned-list response body (one MD5 per line / anywhere in text). */
export function isBanned(body: string, hash: string): boolean {
  if (!/^[a-f0-9]{32}$/.test(hash.toLowerCase())) return false;
  return new RegExp(`\\b${hash.toLowerCase()}\\b`, 'i').test(body);
}

/* ------------------------------------------------------------------ *
 * Engine result parsers.
 * ------------------------------------------------------------------ */

export function parseAhmia(html: string): DarkusResult[] {
  const out: DarkusResult[] = [];
  for (const block of extractBlocks(html, 'li', 'result')) {
    const anchor = firstTag(block, 'a');
    const raw = hrefOf(anchor);
    if (!raw) continue;
    const target = decodeEntities(raw.split('redirect_url=').pop() ?? raw).trim();
    let url = target;
    try {
      url = decodeURIComponent(target);
    } catch {
      /* keep raw target */
    }
    const title = stripTags(firstTag(block, 'h4') ?? '') || url;
    const description = stripTags(firstTag(block, 'p') ?? '');
    const stampTag = firstTag(block, 'span', 'lastSeen');
    const timestamp = stampTag?.match(/data-timestamp=['"]([^'"]*)['"]/i)?.[1]?.trim() ?? null;
    out.push({ title, url, description, timestamp, md5: md5Hex(url) });
  }
  return out;
}

export function parseTorch(html: string): DarkusResult[] {
  const out: DarkusResult[] = [];
  for (const block of extractBlocks(html, 'div', 'result mb-3')) {
    const url = hrefOf(firstTag(block, 'a'));
    if (!url) continue;
    out.push({
      title: stripTags(firstTag(block, 'h5') ?? '') || url,
      url,
      description: stripTags(firstTag(block, 'p') ?? ''),
      timestamp: null,
      md5: md5Hex(url),
    });
  }
  return out;
}

export function parseNotevil(html: string): DarkusResult[] {
  const out: DarkusResult[] = [];
  for (const block of extractBlocks(html, 'div', 'row')) {
    const anchors = [...block.matchAll(/<a\b[^>]*href=['"]([^'"]*)['"][^>]*>([\s\S]*?)<\/a>/gi)];
    const third = anchors[2];
    if (!third) continue;
    const url = decodeEntities(third[1] ?? '');
    out.push({
      title: stripTags(third[2] ?? '') || url,
      url,
      description: stripTags(firstTag(block, 'span') ?? ''),
      timestamp: null,
      md5: md5Hex(url),
    });
  }
  return out;
}

export function parseEngineResults(engineId: string, html: string): DarkusResult[] {
  if (engineId === 'ahmia' || engineId === 'ahmia-onion') return parseAhmia(html);
  if (engineId === 'torch') return parseTorch(html);
  if (engineId === 'notevil') return parseNotevil(html);
  return [];
}

/** Build a live search URL; returns null for engines that require Tor. */
export function searchUrlFor(engineId: string, query: string, days = '7'): string | null {
  const engine = DARKUS_ENGINES.find((e) => e.id === engineId);
  if (!engine || engine.requiresTor) return null;
  return engine.searchTemplate
    .replace('{q}', encodeURIComponent(query))
    .replace('{d}', days === 'all' ? 'all' : encodeURIComponent(days));
}

/* ------------------------------------------------------------------ *
 * Reports + command parsing (all local, no upstream calls).
 * ------------------------------------------------------------------ */

export type DarkusReportFormat = 'txt' | 'md' | 'html' | 'dk';

export function reportText(engineName: string, results: DarkusResult[]): string {
  const lines = [`${engineName} onion-links`, ''];
  for (const r of results) {
    lines.push(
      `Title: ${r.title}`,
      `Url: ${r.url}`,
      `Description: ${r.description}`,
      `Timestamp: ${r.timestamp ?? 'None'}`,
      `MD5-Url: ${r.md5}`,
      ''
    );
  }
  lines.push(`Total Onion ${engineName} Site Found: ${results.length}`);
  return lines.join('\r\n');
}

const escapeHtml = (s: string): string =>
  s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] ?? c);

export function reportHtml(engineName: string, results: DarkusResult[]): string {
  const rows = results
    .map(
      (r, i) => `
    <h4>(${i + 1}) Title: ${escapeHtml(r.title)}</h4>
    <p>Url: <a href="${escapeHtml(r.url)}" target="_blank" rel="noreferrer">${escapeHtml(r.url)}</a></p>
    <p>Description: ${escapeHtml(r.description)}</p>
    <p>Timestamp: ${escapeHtml(r.timestamp ?? 'None')}</p>
    <p>MD5-Url: ${escapeHtml(r.md5)}</p>`
    )
    .join('\n');
  return `<!doctype html><html><head><meta charset="utf-8"><title>Darkus Report</title></head><body>
    <h3>Onion Links found</h3><h4>${escapeHtml(engineName)} — ${results.length} results</h4>
    <div class="results">${rows}</div></body></html>`;
}

export function encodeDk(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

export function renderReport(engineName: string, results: DarkusResult[], format: DarkusReportFormat): string {
  if (format === 'html') return reportHtml(engineName, results);
  const text =
    format === 'md'
      ? [
          `# ${engineName} — ${results.length} onion links`,
          '',
          ...results.flatMap((r) => [
            `## ${r.title}`,
            `- URL: ${r.url}`,
            `- Description: ${r.description}`,
            `- Timestamp: ${r.timestamp ?? 'None'}`,
            `- MD5: ${r.md5}`,
            '',
          ]),
        ].join('\n')
      : reportText(engineName, results);
  return format === 'dk' ? encodeDk(text) : text;
}

export interface DarkusCommand {
  kind: 'search' | 'check' | 'db' | 'help' | 'exit' | 'unknown';
  value: string;
}

export function parseCommand(input: string): DarkusCommand {
  const raw = input.trim();
  if (!raw) return { kind: 'unknown', value: '' };
  const lower = raw.toLowerCase();
  if (lower === 'help') return { kind: 'help', value: '' };
  if (lower === 'darkus-exit') return { kind: 'exit', value: '' };
  if (lower === 'db-a' || lower === 'db-d' || lower === 'db-s') return { kind: 'db', value: lower };
  if (lower.startsWith('--check ')) return { kind: 'check', value: raw.slice(8).trim() };
  return { kind: 'search', value: raw };
}

export function darkusStats() {
  return {
    engines: DARKUS_ENGINES.length,
    live: DARKUS_ENGINES.filter((e) => e.access === 'live').length,
    torOnly: DARKUS_ENGINES.filter((e) => e.requiresTor).length,
    commands: DARKUS_COMMANDS.length,
    blacklistAlgorithm: DARKUS_BLACKLIST.algorithm,
  };
}
