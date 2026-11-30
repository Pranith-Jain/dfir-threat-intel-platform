import { describe, it, expect, beforeEach } from 'vitest';
import {
  loadRulehoundIndex,
  filterRulehoundRules,
  getRulehoundRule,
  rulehoundCacheStats,
  _resetRulehoundCacheForTests,
  type RulehoundIndex,
  type RulehoundRule,
} from './rulehound-manifest';

function mockAssets(idx: unknown): Fetcher {
  return {
    fetch: async (req: Request) => {
      const url = new URL(req.url);
      if (url.pathname !== '/data/rulehound/index.json') return new Response(null, { status: 404 });
      return new Response(JSON.stringify(idx), { headers: { 'content-type': 'application/json' } });
    },
  } as unknown as Fetcher;
}

function rule(id: string, overrides: Partial<RulehoundRule> = {}): RulehoundRule {
  return {
    id,
    title: `Rule ${id}`,
    source: 'Sigma Rules',
    severity: 'High',
    platform: 'windows / security',
    created: '2024-01-01',
    url: `https://example.test/${id}`,
    ingestedAt: '2026-11-29 01:16:46 UTC',
    techniqueIds: ['T1055', 'T1078'],
    techniqueNames: ['Process Injection', 'Valid Accounts'],
    tactics: [{ tactic: 'Execution', tacticId: 'TA0002' }],
    ...overrides,
  };
}

const FAKE: RulehoundIndex = {
  source: 'Rulehound MITRE ATT&CK Detection Rules Catalog',
  sourceUrl: 'https://docs.google.com/spreadsheets/d/test/htmlview#gid=0',
  sheetId: 'test',
  license: 'metadata only',
  builtAt: '2026-11-30',
  syncedAt: '2026-11-30 05:45:22 UTC',
  about: 'test',
  counts: {
    rules: 4,
    tabRows: 5,
    tabs: 2,
    techniques: 3,
    sources: { 'Sigma Rules': 3, 'Elastic Detection Rules': 1 },
    severities: { High: 3, Low: 1 },
  },
  tabs: [
    { tactic: 'Execution', tacticId: 'TA0002', rows: 3, name: 'Execution', gid: '810426169', url: 'https://x' },
    { tactic: 'Stealth', tacticId: 'TA0005', rows: 2, name: 'Stealth', gid: '1283159271', url: 'https://y' },
  ],
  ruleSources: [
    { name: 'Sigma Rules', rules: 3, commit: 'abc1234' },
    { name: 'Elastic Detection Rules', rules: 1, commit: null },
  ],
  rules: [
    rule('r-1'),
    rule('r-2', {
      source: 'Elastic Detection Rules',
      severity: 'Low',
      platform: 'linux / audit',
      techniqueIds: ['T1078.004'],
      techniqueNames: ['Cloud Accounts'],
      tactics: [{ tactic: 'Stealth', tacticId: 'TA0005' }],
    }),
    rule('r-3', { title: 'Certutil download', techniqueIds: ['T1105'], techniqueNames: ['Ingress Tool Transfer'] }),
    rule('r-4', { severity: 'Low', platform: 'macos / osquery' }),
  ],
};

describe('rulehound manifest', () => {
  beforeEach(() => _resetRulehoundCacheForTests());

  it('loads the index from ASSETS and caches it', async () => {
    const assets = mockAssets(FAKE);
    const a = await loadRulehoundIndex(assets);
    const b = await loadRulehoundIndex(assets);
    expect(a).toBe(b);
    expect(rulehoundCacheStats().indexLoaded).toBe(true);
    expect(rulehoundCacheStats().rules).toBe(4);
  });

  it('throws a helpful error when the mirror is missing', async () => {
    await expect(loadRulehoundIndex(mockAssets(null))).rejects.toThrow(/build-rulehound/);
  });

  it('filters by free text across title, id and techniques', () => {
    const res = filterRulehoundRules(FAKE, { q: 'certutil' });
    expect(res.total).toBe(1);
    expect(res.rules[0]!.id).toBe('r-3');
  });

  it('filters by source and severity case-insensitively', () => {
    expect(filterRulehoundRules(FAKE, { source: 'sigma rules' }).total).toBe(3);
    expect(filterRulehoundRules(FAKE, { severity: 'low' }).total).toBe(2);
  });

  it('filters by tactic name or ATT&CK ID', () => {
    expect(filterRulehoundRules(FAKE, { tactic: 'stealth' }).total).toBe(1);
    expect(filterRulehoundRules(FAKE, { tactic: 'TA0005' }).total).toBe(1);
  });

  it('filters by technique ID and platform', () => {
    expect(filterRulehoundRules(FAKE, { technique: 't1078.004' }).total).toBe(1);
    expect(filterRulehoundRules(FAKE, { platform: 'linux' }).total).toBe(1);
  });

  it('paginates without losing the total', () => {
    const res = filterRulehoundRules(FAKE, { limit: 2, offset: 2 });
    expect(res.total).toBe(4);
    expect(res.returned).toBe(2);
    expect(res.rules.map((r) => r.id)).toEqual(['r-3', 'r-4']);
  });

  it('finds one rule by ID case-insensitively', () => {
    expect(getRulehoundRule(FAKE, 'R-1')?.title).toBe('Rule r-1');
    expect(getRulehoundRule(FAKE, 'missing')).toBeNull();
  });
});
