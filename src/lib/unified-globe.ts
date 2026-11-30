/**
 * Unified globe adapter — one event shape for three intelligence surfaces.
 *
 * Sources (all already in this platform, no new upstream calls):
 *   - Global Pulse  (/api/v1/global-pulse) — live event plane, ~31 feeds, WS-backed
 *   - Global Hack Map mirrors (/data/global-hack-map/*.json) — breach victims + patch layer
 *   - CyberView mirror (/data/cyberview/data/events.json) — curated 7-day event set
 *
 * LICENCE BOUNDARY: the CyberView upstream was relicensed proprietary on
 * 2026-11-22 and Global Hack Map has no blanket reuse permission. This adapter
 * therefore keeps only *factual metadata + deep links*: titles, categories,
 * dates, places, sector/org, CVE ids and source URLs. Upstream-written prose
 * (`summary`, `plain`, `exec`, `action`, guides, scenarios) is deliberately NOT
 * read. Descriptions here are assembled locally from structured fields, and
 * every row deep-links its original source.
 *
 * Pure module — no React, no fetch, no bindings. See unified-globe.test.ts.
 */

export type UnifiedSurface = 'pulse' | 'ghm' | 'cyberview';

export type UnifiedCategory =
  | 'incident'
  | 'breach'
  | 'ransomware'
  | 'vulnerability'
  | 'ioc'
  | 'outage'
  | 'policy'
  | 'report'
  | 'enforcement'
  | 'investment'
  | 'other';

export type UnifiedSeverity = 'critical' | 'high' | 'medium' | 'low';

export interface UnifiedFact {
  label: string;
  value: string;
}

export interface UnifiedEvent {
  /** Prefixed id — surfaces keep their own namespaces (p:, g:, c:). */
  id: string;
  surface: UnifiedSurface;
  title: string;
  /** Normalised subject (victim / org / first title clause) for cross-surface dedupe. */
  subject?: string;
  /** Locally assembled from structured fields — never upstream prose. */
  detail: string;
  category: UnifiedCategory;
  severity: UnifiedSeverity;
  status?: string;
  timestamp: string;
  ts: number;
  lat: number;
  lng: number;
  country?: string;
  sector?: string;
  source: string;
  url?: string;
  kind?: string;
  cves: string[];
  facts: UnifiedFact[];
  /** All attributed source links, with the chosen primary one first. */
  sourceLinks?: Array<{ label: string; url: string; primary?: boolean }>;
  kev?: boolean;
  trending?: boolean;
  /** How many distinct surfaces reported this event after dedupe. */
  corroborated: number;
}

/* ─── Minimal structural inputs (avoid importing page components at runtime) ── */

export interface PulseLike {
  id: string;
  kind: string;
  title: string;
  description?: string;
  lat: number;
  lng: number;
  timestamp: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  source: string;
  url?: string;
  country?: string;
  cti?: string;
  kev?: boolean;
  trending?: boolean;
}

export interface GhmIncidentLike {
  id: string;
  victim: string;
  title: string;
  description?: string;
  status: string;
  type: string;
  actor?: string | null;
  records?: number | null;
  place?: string | null;
  country?: string | null;
  lat: number;
  lng: number;
  published: string;
  url: string;
}

/** Only factual CyberView fields are read — the prose fields are not in this shape. */
export interface CyberViewLike {
  id: string;
  title: string;
  category: string;
  severity: number;
  status?: string;
  date?: string;
  org?: string;
  sector?: string;
  country?: string;
  place?: string;
  lat: number;
  lng: number;
  tags?: string[];
  cves?: string[];
  sources?: Array<{ name?: string; url?: string; published?: string }>;
  source_tier?: string;
  validation?: { state?: string; note?: string };
  first_seen?: string;
  updated_at?: string;
}

const CVE_RE = /\bCVE-\d{4}-\d{4,7}\b/gi;

function cvesFrom(text: string): string[] {
  return [...new Set((text.toUpperCase().match(CVE_RE) ?? []).map((s) => s.toUpperCase()))];
}

function geo(lat: unknown, lng: unknown): boolean {
  const a = Number(lat);
  const b = Number(lng);
  return Number.isFinite(a) && Number.isFinite(b) && (a !== 0 || b !== 0) && Math.abs(a) <= 90 && Math.abs(b) <= 180;
}

function stamp(value: string | undefined): number {
  const t = Date.parse(String(value ?? ''));
  return Number.isFinite(t) ? t : 0;
}

function labelKind(kind: string): string {
  return kind.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
}

function categoryFromPulse(kind: string): UnifiedCategory {
  if (kind === 'ransomware') return 'ransomware';
  if (kind === 'breach' || kind === 'secret_leak') return 'breach';
  if (
    ['cve', 'kev', 'exploit', 'cisa_advisory', 'github_advisory', 'malicious_package', 'supply_chain_attacks'].includes(
      kind
    )
  )
    return 'vulnerability';
  if (
    ['ioc_activity', 'ioc_correlation', 'blocklist', 'phishing', 'infostealer', 'c2_tracker', 'malware'].includes(kind)
  )
    return 'ioc';
  if (kind === 'outage') return 'outage';
  if (['policy', 'enforcement'].includes(kind)) return 'policy';
  if (['research', 'briefing', 'rss'].includes(kind)) return 'report';
  return 'incident';
}

/* ─── Per-surface adapters ──────────────────────────────────────────────── */

export function fromPulse(events: PulseLike[]): UnifiedEvent[] {
  return (Array.isArray(events) ? events : [])
    .filter((e) => e && geo(e.lat, e.lng))
    .map((e) => {
      const statusParts = [e.kev ? 'CISA KEV' : '', e.trending ? 'corroborated by 2+ sources' : ''].filter(Boolean);
      const detail = [labelKind(e.kind || 'event'), e.country, e.source, ...statusParts].filter(Boolean).join(' · ');
      return {
        id: `p:${e.id}`,
        surface: 'pulse' as const,
        title: String(e.title ?? '').slice(0, 220),
        subject: String(e.title ?? '')
          .split(/[—:|]/)[0]!
          .trim(),
        detail: detail.slice(0, 240),
        category: categoryFromPulse(e.kind || ''),
        severity: e.severity,
        timestamp: e.timestamp,
        ts: stamp(e.timestamp),
        lat: Number(e.lat),
        lng: Number(e.lng),
        country: e.country,
        source: e.source,
        url: e.url,
        kind: e.kind,
        cves: cvesFrom(`${e.title} ${e.kind ?? ''}`),
        facts: [
          { label: 'Layer', value: labelKind(e.kind || 'unknown') },
          { label: 'Source', value: e.source },
          ...(e.country ? [{ label: 'Country', value: e.country }] : []),
          ...(e.cti ? [{ label: 'CTI', value: e.cti }] : []),
          ...(e.kev ? [{ label: 'Exploitation', value: 'CISA KEV — known exploited' }] : []),
          ...(e.trending ? [{ label: 'Corroboration', value: '2+ independent sources' }] : []),
        ],
        kev: !!e.kev,
        trending: !!e.trending,
        corroborated: 1,
      };
    });
}

const GHM_SEVERITY: Record<string, UnifiedSeverity> = {
  confirmed: 'high',
  reported: 'medium',
  claimed: 'medium',
  precautionary: 'low',
  disputed: 'low',
};

function categoryFromGhm(type: string, title: string): UnifiedCategory {
  const text = `${type} ${title}`.toLowerCase();
  if (/ransom|lockbit|qilin|rhysida|medusa|akira|cl0p/.test(text)) return 'ransomware';
  if (/breach|exfiltrat|data leak/.test(text)) return 'breach';
  if (/outage|power|grid/.test(text)) return 'outage';
  if (/cve|exploit|vulnerab/.test(text)) return 'vulnerability';
  return 'incident';
}

export function fromGhm(incidents: GhmIncidentLike[]): UnifiedEvent[] {
  return (Array.isArray(incidents) ? incidents : [])
    .filter((e) => e && geo(e.lat, e.lng))
    .map((e) => {
      const status = String(e.status ?? 'reported').toLowerCase();
      const detail = [e.type, e.victim, e.country || e.place, status].filter(Boolean).join(' · ');
      return {
        id: `g:${e.id}`,
        surface: 'ghm' as const,
        title: String(e.title || e.victim || '').slice(0, 220),
        subject: String(e.victim ?? '').trim() || undefined,
        detail: detail.slice(0, 240),
        category: categoryFromGhm(String(e.type ?? ''), String(e.title ?? '')),
        severity: GHM_SEVERITY[status] ?? 'medium',
        status,
        timestamp: e.published,
        ts: stamp(e.published),
        lat: Number(e.lat),
        lng: Number(e.lng),
        country: e.country || undefined,
        source: 'Global Hack Map (factual mirror)',
        url: e.url,
        cves: cvesFrom(String(e.title ?? '')),
        facts: [
          { label: 'Victim', value: e.victim },
          { label: 'Evidence', value: status },
          ...(e.actor ? [{ label: 'Actor', value: e.actor }] : []),
          ...(e.records ? [{ label: 'Records', value: e.records.toLocaleString() }] : []),
          ...(e.place ? [{ label: 'Place', value: e.place }] : []),
        ],
        corroborated: 1,
      };
    });
}

const CV_SEVERITY: Record<number, UnifiedSeverity> = { 3: 'high', 2: 'medium', 1: 'low' };

const CV_CATEGORY: Record<string, UnifiedCategory> = {
  incident: 'incident',
  vuln: 'vulnerability',
  outage: 'outage',
  policy: 'policy',
  enforcement: 'enforcement',
  investment: 'investment',
  report: 'report',
};

/**
 * Pick the source that actually supports the incident. The upstream mirror
 * lists every publisher it read, but the first row is not always primary:
 * validation.note names the primary publisher in many records. Organisation
 * self-statements win, then a publisher named in the validation note, then
 * the first URL. Never invent a source for an event with no links.
 */
export function pickPrimarySource(e: CyberViewLike): { name: string; url: string } | null {
  const links = (e.sources ?? []).filter((s) => s?.url && s.url.startsWith('http'));
  if (!links.length) return null;
  const note = String(e.validation?.note ?? '').toLowerCase();
  const org = String(e.org ?? '').toLowerCase();
  const scored = links.map((s, i) => {
    const name = String(s.name ?? '');
    const lower = name.toLowerCase();
    let score = 0;
    if (org && (lower.includes(org) || org.includes(lower.split(/[:(]/)[0]!.trim()))) score += 4;
    if (e.source_tier === 'primary' && lower.includes('official')) score += 2;
    if (note && lower.length > 3 && note.includes(lower.slice(0, 18))) score += 2;
    if (lower.includes('advisory') || lower.includes('press release') || lower.includes('notice')) score += 1;
    return { name: name || 'Source', url: s.url!, score, i };
  });
  scored.sort((a, b) => b.score - a.score || a.i - b.i);
  return { name: scored[0]!.name, url: scored[0]!.url };
}

export function fromCyberView(events: CyberViewLike[]): UnifiedEvent[] {
  return (Array.isArray(events) ? events : [])
    .filter((e) => e && geo(e.lat, e.lng))
    .map((e) => {
      const primary = pickPrimarySource(e);
      const url = primary?.url;
      const source = primary?.name || 'CyberView (factual mirror)';
      const detail = [e.category, e.org, e.sector, e.country || e.place, e.status].filter(Boolean).join(' · ');
      const cves = [...new Set([...(e.cves ?? []), ...cvesFrom(String(e.title ?? ''))])].map((v) => v.toUpperCase());
      return {
        id: `c:${e.id}`,
        surface: 'cyberview' as const,
        title: String(e.title ?? '').slice(0, 220),
        subject:
          String(e.org ?? '').trim() ||
          String(e.title ?? '')
            .split(/[—:|]/)[0]!
            .trim(),
        detail: detail.slice(0, 240),
        category: CV_CATEGORY[String(e.category ?? '')] ?? 'incident',
        severity: CV_SEVERITY[Number(e.severity)] ?? 'medium',
        status: e.status,
        timestamp: String(e.date ?? e.first_seen ?? e.updated_at ?? ''),
        ts: stamp(String(e.date ?? e.first_seen ?? e.updated_at ?? '')),
        lat: Number(e.lat),
        lng: Number(e.lng),
        country: e.country,
        sector: e.sector,
        source,
        url,
        cves,
        facts: [
          ...(e.org ? [{ label: 'Organisation', value: e.org }] : []),
          ...(e.sector ? [{ label: 'Sector', value: e.sector }] : []),
          ...(e.status ? [{ label: 'Status', value: e.status }] : []),
          ...(e.place ? [{ label: 'Place', value: e.place }] : []),
          ...(cves.length ? [{ label: 'CVEs', value: cves.slice(0, 5).join(', ') }] : []),
          ...(e.tags?.length ? [{ label: 'Tags', value: e.tags.slice(0, 5).join(', ') }] : []),
          ...(e.source_tier ? [{ label: 'Source tier', value: e.source_tier }] : []),
          ...(e.validation?.state ? [{ label: 'Validation', value: e.validation.state }] : []),
          ...((e.sources?.length ?? 0) > 1 ? [{ label: 'Sources read', value: String(e.sources!.length) }] : []),
        ],
        sourceLinks: (e.sources ?? [])
          .filter((s) => s?.url && s.url.startsWith('http'))
          .map((s) => ({ label: s.name || 'Source', url: s.url!, primary: s.url === url })),
        corroborated: 1,
      };
    });
}

/* ─── Merge / corroboration ─────────────────────────────────────────────── */

function dedupeKey(e: UnifiedEvent): string {
  const subject = (e.subject || e.title)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '')
    .slice(0, 48);
  return `${e.category}:${subject}:${new Date(e.ts).toISOString().slice(0, 10)}`;
}

/** Highest-priority representative wins ties: live Pulse, then GHM, then CyberView. */
const SURFACE_PRIORITY: Record<UnifiedSurface, number> = { pulse: 3, ghm: 2, cyberview: 1 };

export function mergeUnified(...lists: UnifiedEvent[][]): UnifiedEvent[] {
  const byKey = new Map<string, UnifiedEvent>();
  for (const list of lists) {
    for (const e of list) {
      const key = dedupeKey(e);
      const prev = byKey.get(key);
      if (!prev) {
        byKey.set(key, e);
        continue;
      }
      const winner = SURFACE_PRIORITY[e.surface] > SURFACE_PRIORITY[prev.surface] ? e : prev;
      const other = winner === e ? prev : e;
      byKey.set(key, {
        ...winner,
        corroborated: Math.max(winner.corroborated, other.corroborated) + 1,
        cves: [...new Set([...winner.cves, ...other.cves])],
        sourceLinks: [
          ...new Map([...(winner.sourceLinks ?? []), ...(other.sourceLinks ?? [])].map((s) => [s.url, s])).values(),
        ],
        facts: [...winner.facts, { label: 'Also seen in', value: other.source }],
        kev: winner.kev || other.kev,
        trending: winner.trending || other.trending,
      });
    }
  }
  return [...byKey.values()].sort((a, b) => b.ts - a.ts);
}

/* ─── Filtering ─────────────────────────────────────────────────────────── */

export interface UnifiedFilter {
  q?: string;
  window?: '24h' | '7d' | '30d' | 'all';
  severities?: Set<UnifiedSeverity>;
  categories?: Set<UnifiedCategory>;
  surfaces?: Set<UnifiedSurface>;
  status?: Set<string>;
  kinds?: Set<string>;
}

export const WINDOW_MS: Record<Exclude<UnifiedFilter['window'], undefined | 'all'>, number> = {
  '24h': 86_400_000,
  '7d': 7 * 86_400_000,
  '30d': 30 * 86_400_000,
};

export function filterUnified(events: UnifiedEvent[], f: UnifiedFilter = {}, now = Date.now()): UnifiedEvent[] {
  const needle = f.q?.trim().toLowerCase();
  const cutoff = f.window && f.window !== 'all' ? now - WINDOW_MS[f.window] : 0;
  return events.filter((e) => {
    if (f.window && f.window !== 'all' && e.ts < cutoff) return false;
    if (f.severities?.size && !f.severities.has(e.severity)) return false;
    if (f.categories?.size && !f.categories.has(e.category)) return false;
    if (f.surfaces?.size && !f.surfaces.has(e.surface)) return false;
    if (f.status?.size && e.status && !f.status.has(e.status)) return false;
    if (f.kinds?.size && e.kind && !f.kinds.has(e.kind)) return false;
    if (
      needle &&
      !`${e.title} ${e.detail} ${e.country ?? ''} ${e.sector ?? ''} ${e.source} ${e.cves.join(' ')}`
        .toLowerCase()
        .includes(needle)
    ) {
      return false;
    }
    return true;
  });
}

/** Summarise the current result set for the segmented signal rail. */
export function unifiedStats(events: UnifiedEvent[]): {
  total: number;
  geo: number;
  bySeverity: Record<UnifiedSeverity, number>;
  bySurface: Record<UnifiedSurface, number>;
  byDay: Array<{ date: string; count: number }>;
  corroborated: number;
} {
  const bySeverity: Record<UnifiedSeverity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  const bySurface: Record<UnifiedSurface, number> = { pulse: 0, ghm: 0, cyberview: 0 };
  const days = new Map<string, number>();
  let geoCount = 0;
  let corroborated = 0;
  for (const e of events) {
    bySeverity[e.severity]++;
    bySurface[e.surface]++;
    if (geo(e.lat, e.lng)) geoCount++;
    if (e.corroborated > 1) corroborated++;
    const day = new Date(e.ts).toISOString().slice(0, 10);
    days.set(day, (days.get(day) ?? 0) + 1);
  }
  return {
    total: events.length,
    geo: geoCount,
    bySeverity,
    bySurface,
    corroborated,
    byDay: [...days.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([date, count]) => ({ date, count })),
  };
}
