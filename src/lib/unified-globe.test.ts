import { describe, it, expect } from 'vitest';
import {
  fromPulse,
  fromGhm,
  fromCyberView,
  mergeUnified,
  filterUnified,
  unifiedStats,
  type PulseLike,
  type GhmIncidentLike,
  type CyberViewLike,
} from './unified-globe';

const pulse: PulseLike[] = [
  {
    id: '1',
    kind: 'ransomware',
    title: 'Acme Corp — qilin',
    lat: 52.5,
    lng: -1.4,
    timestamp: '2026-11-29T12:00:00Z',
    severity: 'critical',
    source: 'ransomlook',
    country: 'UK',
    kev: false,
    trending: true,
    url: 'https://example.test/1',
  },
  {
    id: '2',
    kind: 'cve',
    title: 'CVE-2026-109618 RCE',
    lat: 0,
    lng: 0,
    timestamp: '2026-11-29T12:00:00Z',
    severity: 'high',
    source: 'NVD',
  },
];

const ghm: GhmIncidentLike[] = [
  {
    id: 'g1',
    victim: 'Acme Corp',
    title: 'Acme Corp: Confirmed cyberattack',
    status: 'confirmed',
    type: 'Ransomware',
    lat: 52.5,
    lng: -1.4,
    published: 'Sat, 29 Nov 2026 12:00:00 GMT',
    url: 'https://globalhackmap.vercel.app/incident/g1',
    records: 4200,
    actor: 'qilin',
    country: 'UK',
  },
];

const cv: CyberViewLike[] = [
  {
    id: 'c1',
    title: 'Portugal energy firm reports outage',
    category: 'incident',
    severity: 3,
    status: 'confirmed',
    date: '2026-11-29',
    org: 'Energia SA',
    sector: 'Energy',
    country: 'Portugal',
    lat: 38.7,
    lng: -9.1,
    tags: ['outage'],
    sources: [{ name: 'Reuters', url: 'https://example.test/reuters' }],
  },
];

describe('unified globe adapter', () => {
  it('maps Pulse events and drops non-geo rows', () => {
    const out = fromPulse(pulse);
    expect(out).toHaveLength(1);
    expect(out[0]!.surface).toBe('pulse');
    expect(out[0]!.category).toBe('ransomware');
    expect(out[0]!.trending).toBe(true);
    expect(out[0]!.detail).toContain('Ransomware');
  });

  it('maps GHM incidents with evidence status and no upstream prose', () => {
    const out = fromGhm(ghm)[0]!;
    expect(out.surface).toBe('ghm');
    expect(out.severity).toBe('high');
    expect(out.status).toBe('confirmed');
    expect(out.facts.find((f) => f.label === 'Evidence')?.value).toBe('confirmed');
    expect(JSON.stringify(out)).not.toContain('confidential');
  });

  it('maps CyberView factual fields only — never the prose fields', () => {
    const out = fromCyberView(cv)[0]!;
    expect(out.surface).toBe('cyberview');
    expect(out.severity).toBe('high');
    expect(out.sector).toBe('Energy');
    expect(out.url).toBe('https://example.test/reuters');
    expect(Object.keys(out)).not.toContain('summary');
    expect(Object.keys(out)).not.toContain('action');
  });

  it('corroborates the same event across surfaces without duplicating it', () => {
    const merged = mergeUnified(fromPulse(pulse), fromGhm(ghm), fromCyberView(cv));
    expect(merged).toHaveLength(2);
    const acme = merged.find((e) => e.title.includes('Acme'))!;
    expect(acme.surface).toBe('pulse'); // freshest/live representative wins
    expect(acme.corroborated).toBe(2);
    expect(acme.facts.some((f) => f.label === 'Also seen in')).toBe(true);
  });

  it('filters by window, severity, category, surface and text', () => {
    const all = mergeUnified(fromPulse(pulse), fromGhm(ghm), fromCyberView(cv));
    const now = Date.parse('2026-12-02T00:00:00Z');
    expect(filterUnified(all, { q: 'portugal' }, now)).toHaveLength(1);
    expect(filterUnified(all, { window: '24h' }, now)).toHaveLength(0);
    expect(filterUnified(all, { window: '7d' }, now)).toHaveLength(2);
    expect(filterUnified(all, { severities: new Set(['high']) }, now)).toHaveLength(1);
    expect(filterUnified(all, { surfaces: new Set(['ghm']) }, now)).toHaveLength(0); // deduped into pulse
  });

  it('summarises severity, surface, day buckets and corroboration', () => {
    const all = mergeUnified(fromPulse(pulse), fromGhm(ghm), fromCyberView(cv));
    const s = unifiedStats(all);
    expect(s.total).toBe(2);
    expect(s.geo).toBe(2);
    expect(s.corroborated).toBe(1);
    expect(s.bySeverity.critical).toBe(1);
    expect(s.byDay).toHaveLength(1);
  });
});
