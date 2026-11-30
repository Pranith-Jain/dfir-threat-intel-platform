/**
 * Rich detail assembly for one Unified Globe point.
 *
 * A globe point carries only a title, kind and source. This module joins it to
 * the other active, factual mirrors already on the platform so a click shows
 * the whole picture: breach facts, ransomware claims, exploited/trending CVEs
 * and the trending context behind the event.
 *
 * Licence boundary: CyberView and Global Hack Map are metadata/deep-link
 * mirrors. Only structured fields are read here; upstream prose bodies are not.
 * Every signal deep-links its original source.
 */

import type { UnifiedEvent, UnifiedFact } from './unified-globe';

export type DetailSignalKind = 'breach' | 'ransomware' | 'cve' | 'trending' | 'patch' | 'context';

export interface DetailSignal {
  id: string;
  kind: DetailSignalKind;
  label: string;
  title: string;
  detail: string;
  source: string;
  url?: string;
  severity?: string;
  ts?: number;
  score?: string;
}

export interface UnifiedDetail {
  facts: UnifiedFact[];
  signals: DetailSignal[];
  sources: Array<{ label: string; url: string; primary?: boolean }>;
  cves: string[];
  corroboration: number;
  freshness: { newestSourceTs: number; ageHours: number; stale: boolean };
}

/* ─── Structural inputs (factual fields only) ─────────────────────────── */

export interface GhIncidentRow {
  id: string;
  victim?: string;
  title?: string;
  description?: string;
  status?: string;
  type?: string;
  actor?: string | null;
  country?: string | null;
  records?: number | null;
  published?: string;
  url?: string;
}
export interface TcVictimRow {
  id: string;
  victim?: string;
  group?: string | null;
  sector?: string | null;
  country?: string | null;
  pubDate?: string;
  link?: string;
}
export interface TrendingCveRow {
  id: string;
  rank?: number;
  title?: string;
  severity?: string;
  cvss?: number | null;
  exploited?: boolean;
  people?: number;
  posts?: number;
  lastPostedAt?: string;
  url?: string;
}
export interface OffseqThreatRow {
  slug?: string;
  id?: string;
  title?: string;
  severity?: string;
  cvssScore?: number | null;
  exploited?: boolean;
  knownExploitsInWild?: boolean;
  publishedDate?: string;
  cveId?: string;
  cveIds?: string[];
  url?: string;
  source?: string;
}
export interface GhPatchRow {
  key: string;
  title?: string;
  vendor?: string | null;
  product?: string | null;
  cves?: string[];
  exploited?: boolean;
  ransomware?: boolean;
  kevAdded?: string | null;
  epss?: number | null;
  cvss?: number | null;
  who?: string;
  fix?: string;
  url?: string;
}
export interface CyberEventRow {
  id: string;
  title?: string;
  category?: string;
  status?: string;
  severity?: number;
  date?: string;
  country?: string;
  org?: string;
  sector?: string;
  cves?: string[];
  sources?: Array<{ name?: string; url?: string }>;
}
export interface PulseRow {
  id: string;
  kind?: string;
  title?: string;
  timestamp?: string;
  severity?: string;
  source?: string;
  url?: string;
  trending?: boolean;
  kev?: boolean;
  country?: string;
}

export interface DetailContext {
  ghmIncidents?: GhIncidentRow[];
  tcVictims?: TcVictimRow[];
  trendingCves?: TrendingCveRow[];
  offseqThreats?: OffseqThreatRow[];
  ghmPatches?: GhPatchRow[];
  cyberEvents?: CyberEventRow[];
  pulseEvents?: PulseRow[];
  now?: number;
}

/* ─── Matching helpers ─────────────────────────────────────────────────── */

function norm(value: string | undefined | null): string {
  return String(value ?? '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ')
    .trim();
}

function subjectTokens(e: UnifiedEvent): string[] {
  return norm(e.subject || e.title)
    .split(' ')
    .filter((t) => t.length > 3);
}

const STOPWORDS = new Set([
  'reports',
  'report',
  'says',
  'said',
  'after',
  'from',
  'with',
  'into',
  'about',
  'attack',
  'attacks',
  'cyber',
  'security',
  'company',
  'government',
  'unknown',
  'other',
  'more',
  'claims',
  'claimed',
  'team',
  'group',
  'labs',
  'systems',
  'center',
  'centre',
  'service',
  'services',
  'bureau',
  'agency',
  'digital',
  'global',
  'network',
  'news',
  'press',
  'office',
  'department',
  'incident',
]);

function overlaps(e: UnifiedEvent, text: string | undefined): number {
  const words = new Set(norm(text).split(' '));
  let hits = 0;
  for (const t of subjectTokens(e)) {
    if (!STOPWORDS.has(t) && words.has(t)) hits++;
  }
  return hits;
}

/** Same country and same day is contextual, never proof that the two records
 * describe the same incident. Use it only for the context section. */
function samePlaceDay(e: UnifiedEvent, country: string | null | undefined, ts: number | undefined): boolean {
  if (!e.country || !country || !ts || !e.ts) return false;
  return (
    e.country.toLowerCase() === country.toLowerCase() &&
    new Date(e.ts).toISOString().slice(0, 10) === new Date(ts).toISOString().slice(0, 10)
  );
}

const stamp = (v: string | undefined): number | undefined => {
  const t = Date.parse(String(v ?? ''));
  return Number.isFinite(t) ? t : undefined;
};

function pickPrimaryFromSources(
  sources: Array<{ name?: string; url?: string }> | undefined,
  org: string | null | undefined
): { name: string; url: string } | null {
  const links = (sources ?? []).filter((s) => s?.url && s.url.startsWith('http'));
  if (!links.length) return null;
  const key =
    String(org ?? '')
      .toLowerCase()
      .split(' ')[0] ?? '';
  const sorted = [...links].sort((a, b) => {
    const score = (s: { name?: string }) =>
      key &&
      String(s.name ?? '')
        .toLowerCase()
        .includes(key)
        ? 1
        : 0;
    return score(b) - score(a);
  });
  return { name: sorted[0]!.name || 'Source', url: sorted[0]!.url! };
}

function shortDetail(text: string | undefined, fallback: string): string {
  return (
    String(text ?? '')
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, 180) || fallback
  );
}

/* ─── Public builder ───────────────────────────────────────────────────── */

export function buildUnifiedDetail(e: UnifiedEvent, ctx: DetailContext = {}): UnifiedDetail {
  const now = ctx.now ?? Date.now();
  const signals: DetailSignal[] = [];
  const cves = new Set(e.cves);

  // Breach facts: only subject-matched records. Same country/day is context,
  // never an assertion that two different victims are the same incident.
  let contextCount = 0;
  for (const i of ctx.ghmIncidents ?? []) {
    const ts = stamp(i.published);
    const strict = overlaps(e, `${i.victim} ${i.title}`) > 0;
    if (!strict && !samePlaceDay(e, i.country, ts)) continue;
    signals.push({
      id: `ghm:${i.id}`,
      kind: strict ? 'breach' : 'context',
      label: strict ? 'Breach' : 'Same-day context',
      title: i.victim || i.title || 'Breach victim',
      detail: shortDetail(
        i.description,
        `${i.type ?? 'incident'} · ${i.status ?? 'status unknown'} · ${i.country ?? 'country unknown'}`
      ),
      source: 'Global Hack Map mirror',
      url: i.url,
      severity: i.status,
      ts,
      score: i.records ? `${i.records.toLocaleString()} records` : undefined,
    });
  }
  for (const c of ctx.cyberEvents ?? []) {
    if (c.category !== 'incident' && c.category !== 'enforcement') continue;
    const strict = overlaps(e, `${c.org} ${c.title}`) > 0;
    if (!strict && !samePlaceDay(e, c.country, stamp(c.date))) continue;
    if (!strict && contextCount >= 2) continue;
    if (!strict) contextCount++;
    // Use the primary publisher that the record itself attributes, not just
    // the first URL in the list.
    const primaryName = pickPrimaryFromSources(c.sources, c.org);
    const url = primaryName?.url ?? c.sources?.find((s) => s?.url)?.url;
    signals.push({
      id: `cv:${c.id}`,
      kind: strict ? 'breach' : 'context',
      label: strict ? 'Verified event' : 'Same-day context',
      title: c.title || c.org || 'Incident',
      detail: shortDetail(
        undefined,
        `${c.category ?? 'incident'} · ${c.org ?? 'organisation unknown'} · ${c.sector ?? 'sector unknown'} · ${c.status ?? 'status unknown'}`
      ),
      source: primaryName?.name ? `${primaryName.name} (CyberView mirror)` : 'CyberView mirror',
      url,
      severity: c.severity === 3 ? 'high' : c.severity === 2 ? 'medium' : 'low',
      ts: stamp(c.date),
    });
  }

  // Ransomware: Pulse ransomware events + ThreatCluster dark-web victims.
  for (const p of ctx.pulseEvents ?? []) {
    if (p.kind !== 'ransomware' && p.kind !== 'breach') continue;
    if (!overlaps(e, p.title)) continue;
    signals.push({
      id: `pulse:${p.id}`,
      kind: 'ransomware',
      label: 'Ransomware claim',
      title: p.title || 'Ransomware victim',
      detail: shortDetail(undefined, `${p.source ?? 'live feed'} · ${p.country ?? 'country unknown'}`),
      source: p.source || 'Global Pulse',
      url: p.url,
      severity: p.severity,
      ts: stamp(p.timestamp),
      score: p.kev ? 'CISA KEV' : p.trending ? 'trending' : undefined,
    });
  }
  for (const v of ctx.tcVictims ?? []) {
    const strict = overlaps(e, `${v.victim} ${v.group ?? ''}`) > 0;
    if (!strict && !samePlaceDay(e, v.country, stamp(v.pubDate))) continue;
    if (!strict && contextCount >= 2) continue;
    if (!strict) contextCount++;
    signals.push({
      id: `tc:${v.id}`,
      kind: strict ? 'ransomware' : 'context',
      label: strict ? 'Dark-web victim' : 'Same-day context',
      title: v.victim || 'Victim',
      detail: shortDetail(
        undefined,
        `${v.group ?? 'group unknown'} · ${v.sector ?? 'sector unknown'} · ${v.country ?? 'country unknown'}`
      ),
      source: 'ThreatCluster dark-web mirror',
      url: v.link,
      ts: stamp(v.pubDate),
      score: v.group ?? undefined,
    });
  }

  // Exploited / trending CVEs: trending attention, OffSeq, patch layer.
  const trendRows = ctx.trendingCves ?? [];
  for (const t of trendRows) {
    const matchCve = e.cves.includes(t.id);
    if (!matchCve && !overlaps(e, t.title)) continue;
    cves.add(t.id);
    signals.push({
      id: `trend:${t.id}`,
      kind: 'trending',
      label: 'Trending CVE',
      title: t.id,
      detail: shortDetail(t.title, 'Trending vulnerability'),
      source: 'VulnTracker attention mirror',
      url: t.url,
      severity: t.severity,
      ts: stamp(t.lastPostedAt),
      score: `rank ${t.rank ?? '?'} · ${t.people ?? 0} people · ${t.posts ?? 0} posts`,
    });
  }
  for (const t of ctx.offseqThreats ?? []) {
    const ids = t.cveIds ?? (t.cveId ? [t.cveId] : []);
    // Match against the accumulated CVE set too: a trending row may have
    // introduced the id before this escalation row is considered. Only add
    // ids after the match, otherwise every unrelated CVE leaks into the popup.
    if (!ids.some((id) => cves.has(id)) && !overlaps(e, t.title)) continue;
    for (const id of ids) cves.add(id);
    signals.push({
      id: `offseq:${t.slug ?? t.id}`,
      kind: 'cve',
      label: 'CVE escalation',
      title: ids[0] || t.title || 'CVE',
      detail: shortDetail(t.title, 'CVE escalation from OffSeq Threat Radar'),
      source: 'OffSeq radar mirror',
      url: t.url,
      severity: t.severity,
      ts: stamp(t.publishedDate),
      score: t.knownExploitsInWild ? 'exploited in the wild' : t.exploited ? 'exploitation flagged' : undefined,
    });
  }
  for (const p of ctx.ghmPatches ?? []) {
    if (!p.cves?.some((id) => cves.has(id)) && !overlaps(e, `${p.title} ${p.vendor} ${p.product}`)) continue;
    for (const id of p.cves ?? []) cves.add(id);
    signals.push({
      id: `patch:${p.key}`,
      kind: 'patch',
      label: 'Patch now',
      title: p.title || `${p.vendor ?? ''} ${p.product ?? ''}`.trim() || 'Advisory',
      detail: shortDetail(p.fix, p.who ?? 'Patch guidance from the public patch feed'),
      source: 'Global Hack Map patch mirror',
      url: p.url,
      score:
        [
          p.kevAdded ? `KEV ${p.kevAdded}` : '',
          p.cvss ? `CVSS ${p.cvss}` : '',
          p.epss ? `EPSS ${(p.epss * 100).toFixed(1)}%` : '',
        ]
          .filter(Boolean)
          .join(' · ') || undefined,
    });
  }

  // Context: same place and same day only. Never present these as the source
  // of the clicked incident, and keep the list short.
  let sameDayContext = 0;
  for (const c of (ctx.cyberEvents ?? []).slice(0, 400)) {
    if (sameDayContext >= 2 || !samePlaceDay(e, c.country, stamp(c.date))) continue;
    sameDayContext++;
    const primary = pickPrimaryFromSources(c.sources, c.org);
    signals.push({
      id: `ctx-cv:${c.id}`,
      kind: 'context',
      label: 'Same-day context',
      title: c.title || 'Related event',
      detail: shortDetail(undefined, `${c.category ?? 'event'} · ${c.org ?? 'organisation unknown'}`),
      source: primary?.name ?? 'CyberView mirror',
      url: primary?.url,
      ts: stamp(c.date),
    });
  }

  // Rank: matching the subject beats same-day context; recency breaks ties.
  const priority: Record<DetailSignalKind, number> = {
    breach: 5,
    ransomware: 5,
    cve: 4,
    trending: 4,
    patch: 3,
    context: 2,
  };
  signals.sort((a, b) => priority[b.kind] - priority[a.kind] || (b.ts ?? 0) - (a.ts ?? 0));

  const sources: Array<{ label: string; url: string; primary?: boolean }> = [];
  const addSource = (label: string, url: string | undefined, primary = false) => {
    if (!url || sources.some((s) => s.url === url)) return;
    sources.push({ label, url, primary });
  };
  // Primary publisher chosen from the event's own attribution, not a guessed
  // first-row fallback. Keep the remaining publishers visible as well.
  for (const s of e.sourceLinks ?? []) addSource(s.label, s.url, s.primary);
  addSource('Original source', e.url, sources.length === 0);
  // Only records that actually matched the subject contribute source links.
  for (const s of signals.filter((x) => x.kind !== 'context').slice(0, 8)) addSource(s.label, s.url);

  const newest = signals.reduce((m, s) => Math.max(m, s.ts ?? 0), e.ts);
  return {
    facts: e.facts,
    signals: signals.slice(0, 16),
    sources,
    cves: [...cves],
    corroboration: e.corroborated,
    freshness: {
      newestSourceTs: newest,
      ageHours: Math.max(0, (now - newest) / 3600_000),
      stale: now - newest > 48 * 3600_000,
    },
  };
}
