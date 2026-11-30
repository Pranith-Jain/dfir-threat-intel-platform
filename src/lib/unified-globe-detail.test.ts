import { describe, it, expect } from 'vitest';
import { fromPulse, type UnifiedEvent } from './unified-globe';
import { buildUnifiedDetail, type DetailContext } from './unified-globe-detail';

const event: UnifiedEvent = fromPulse([
  {
    id: 'r-1',
    kind: 'ransomware',
    title: 'Acme Corp — qilin',
    lat: 52.5,
    lng: -1.4,
    timestamp: '2026-11-29T12:00:00Z',
    severity: 'critical',
    source: 'ransomlook',
    country: 'UK',
    trending: true,
    url: 'https://example.test/rule',
  },
])[0]!;

const ctx: DetailContext = {
  now: Date.parse('2026-11-30T00:00:00Z'),
  ghmIncidents: [
    {
      id: 'g1',
      victim: 'Acme Corp',
      title: 'Acme Corp: Confirmed cyberattack',
      status: 'confirmed',
      type: 'Ransomware',
      records: 4200,
      country: 'UK',
      published: '2026-11-29T13:00:00Z',
      url: 'https://ghm.test/g1',
    },
  ],
  tcVictims: [
    {
      id: 'tc1',
      victim: 'Acme Corp',
      group: 'qilin',
      sector: 'Finance',
      country: 'UK',
      pubDate: '2026-11-29T14:00:00Z',
      link: 'https://tc.test/v1',
    },
  ],
  trendingCves: [
    {
      id: 'CVE-2026-109618',
      rank: 1,
      title: 'Acme product RCE',
      severity: 'CRITICAL',
      exploited: true,
      people: 24,
      posts: 28,
      lastPostedAt: '2026-11-29T15:00:00Z',
      url: 'https://trend.test/1',
    },
  ],
  offseqThreats: [
    {
      slug: 'cve-2026-109618-rce',
      title: 'CVE-2026-109618: RCE',
      cveId: 'CVE-2026-109618',
      severity: 'critical',
      knownExploitsInWild: true,
      publishedDate: '2026-11-29T16:00:00Z',
      url: 'https://offseq.test/1',
    },
  ],
  ghmPatches: [
    {
      key: 'acme|product',
      cves: ['CVE-2026-109618'],
      title: 'Acme product fix',
      who: 'Anyone running Acme',
      fix: 'Upgrade to 2.1',
      kevAdded: '2026-11-28',
      cvss: 9.8,
      url: 'https://ghm.test/patch',
    },
  ],
  cyberEvents: [
    {
      id: 'c1',
      title: 'Acme Corp incident reported',
      category: 'incident',
      status: 'confirmed',
      severity: 3,
      date: '2026-11-29',
      org: 'Acme Corp',
      country: 'UK',
      sources: [{ name: 'Reuters', url: 'https://cv.test/1' }],
    },
    {
      id: 'c2',
      title: 'Unrelated retailer outage in the same country',
      category: 'outage',
      status: 'developing',
      severity: 1,
      date: '2026-11-29',
      org: 'Other Retailer',
      country: 'UK',
      sources: [{ name: 'Local News', url: 'https://cv.test/unrelated' }],
    },
  ],
};

describe('unified globe detail', () => {
  it('joins breach, ransomware, CVE and patch signals for a point', () => {
    const d = buildUnifiedDetail(event, ctx);
    const kinds = new Set(d.signals.map((s) => s.kind));
    expect(kinds.has('breach')).toBe(true);
    expect(kinds.has('ransomware')).toBe(true);
    expect(kinds.has('cve')).toBe(true);
    expect(kinds.has('trending')).toBe(true);
    expect(kinds.has('patch')).toBe(true);
    expect(kinds.has('context')).toBe(true);
  });

  it('never presents a same-country/day event as a source of the incident', () => {
    const d = buildUnifiedDetail(event, ctx);
    expect(d.signals.some((s) => s.id === 'ctx-cv:c2' && s.kind === 'context')).toBe(true);
    expect(d.sources.some((s) => s.url === 'https://cv.test/unrelated')).toBe(false);
  });

  it('collects CVE ids and source links for pivots', () => {
    const d = buildUnifiedDetail(event, ctx);
    expect(d.cves).toContain('CVE-2026-109618');
    expect(d.sources.some((s) => s.url === 'https://ghm.test/g1')).toBe(true);
    expect(d.sources.some((s) => s.label === 'Original source')).toBe(true);
  });

  it('reports freshness from the newest joined source', () => {
    const d = buildUnifiedDetail(event, ctx);
    expect(d.freshness.stale).toBe(false);
    expect(d.freshness.newestSourceTs).toBe(Date.parse('2026-11-29T16:00:00Z'));
    const stale = buildUnifiedDetail(event, { ...ctx, now: Date.parse('2026-12-10T00:00:00Z') });
    expect(stale.freshness.stale).toBe(true);
  });

  it('degrades to original facts when no cross-source records match', () => {
    const d = buildUnifiedDetail(event, { now: Date.parse('2026-11-30T00:00:00Z') });
    expect(d.signals).toHaveLength(0);
    expect(d.facts.length).toBeGreaterThan(0);
    expect(d.sources.some((s) => s.label === 'Original source')).toBe(true);
  });
});
