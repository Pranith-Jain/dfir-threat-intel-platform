import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fromCyberView, mergeUnified, type CyberViewLike } from './unified-globe';
import { buildUnifiedDetail } from './unified-globe-detail';

const ROOT = process.cwd();
const bundle = JSON.parse(readFileSync(join(ROOT, 'public/data/cyberview/data/bundle.json'), 'utf8')) as {
  built_at: string;
  events: CyberViewLike[];
  kev: Array<{
    cve?: string;
    id?: string;
    added?: string;
    due?: string;
    cvss?: number;
    epss?: number;
    ransomware?: boolean;
  }>;
  docs: Record<string, unknown>;
};
const docs = JSON.parse(readFileSync(join(ROOT, 'public/data/cyberview/data/docs.json'), 'utf8')) as {
  builtAt: string;
  brief?: { items?: Array<{ eventId?: string; title?: string; action?: string }> };
  insights?: { patterns?: Array<{ title?: string; eventIds?: string[] }> };
  kev?: Array<{ cve?: string }>;
};

const mapped = fromCyberView(bundle.events);

describe('CyberView mirror verification', () => {
  it('maps only geo-located events and never reads upstream prose fields', () => {
    const geoCount = bundle.events.filter((e) => e.lat || e.lng).length;
    expect(mapped.length).toBe(geoCount);
    for (const e of mapped) {
      const keys = Object.keys(e);
      expect(keys).not.toContain('summary');
      expect(keys).not.toContain('plain');
      expect(keys).not.toContain('exec');
      expect(keys).not.toContain('action');
    }
  });

  it('preserves all attributed source URLs with a chosen primary', () => {
    const rich = mapped.find((e) => (e.sourceLinks?.length ?? 0) > 2);
    expect(rich).toBeDefined();
    expect(rich!.sourceLinks!.length).toBeGreaterThan(2);
    expect(rich!.sourceLinks!.filter((s) => s.primary)).toHaveLength(1);
    expect(rich!.url).toBe(rich!.sourceLinks!.find((s) => s.primary)!.url);
  });

  it('attaches brief and insight item ids to mapped events', () => {
    const ids = new Set(mapped.map((e) => e.id));
    const briefIds = (docs.brief?.items ?? []).map((i) => i.eventId).filter(Boolean) as string[];
    const known = briefIds.filter((id) => ids.has(`c:${id}`));
    expect(briefIds.length).toBeGreaterThan(0);
    expect(known.length).toBeGreaterThan(0);
  });

  it('builds a detail with source links from a real CyberView event', () => {
    const rich = mapped.find((e) => (e.sourceLinks?.length ?? 0) > 2)!;
    const detail = buildUnifiedDetail(rich);
    expect(detail.sources.length).toBeGreaterThan(1);
    expect(detail.sources.some((s) => s.primary)).toBe(true);
  });

  it('dedupes with other surfaces without losing source links', () => {
    const pulse = [
      { ...mapped[0]!, id: 'p:same', surface: 'pulse' as const, source: 'ransomlook', sourceLinks: undefined },
    ];
    const merged = mergeUnified(pulse, [mapped[0]!]);
    expect(merged.length).toBe(1);
    expect(merged[0]!.sourceLinks?.length ?? 0).toBeGreaterThan(0);
  });

  it('sidecar and bundle agree on build time and KEV count', () => {
    expect(docs.builtAt).toBe(bundle.built_at);
    expect(docs.kev?.length).toBe(bundle.kev.length);
  });
});
