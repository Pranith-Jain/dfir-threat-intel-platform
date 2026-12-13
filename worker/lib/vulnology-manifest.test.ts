import { describe, it, expect, beforeEach } from 'vitest';
import {
  loadVulnologyIndex,
  loadVulnologyProofs,
  filterVulnologyWeaknesses,
  getVulnologyWeaknessFromIndex,
  getVulnologyWeakness,
  filterVulnologyViews,
  filterVulnologyProofs,
  vulnologyCacheStats,
  _resetVulnologyCacheForTests,
  type VulnologyIndex,
  type VulnologyProofFile,
  type VulnologyWeakness,
} from './vulnology-manifest';

function mockAssets(files: Record<string, unknown>): Fetcher {
  return {
    fetch: async (req: Request) => {
      const data = files[new URL(req.url).pathname];
      if (data === undefined) return new Response(null, { status: 404 });
      return new Response(JSON.stringify(data), { headers: { 'content-type': 'application/json' } });
    },
  } as unknown as Fetcher;
}

const weakness = (id: string, name: string, formalized = true): VulnologyWeakness => ({
  id,
  name,
  abstraction: 'Base',
  status: 'Stable',
  structure: 'Simple',
  isCwe: true,
  formalized,
  clauseCount: formalized ? 2 : 0,
  theoremCount: formalized ? 3 : 0,
  boundaryCount: formalized ? 1 : 0,
  module: formalized ? `Vulnology.CWE.${name.replace(/\s/g, '')}` : null,
  url: `https://cyber.chainreactors.cn/#/vuln/${id}`,
  sourceUrl: `https://github.com/chainreactors/vulnology/blob/main/Vulnology/CWE/${id}.lean`,
});

const INDEX: VulnologyIndex = {
  generatedAt: '2026-12-13T00:00:00.000Z',
  upstream: {
    repo: 'https://github.com/chainreactors/vulnology',
    licence: 'PolyForm Noncommercial License 1.0.0 (noncommercial use only)',
    platform: 'https://cyber.chainreactors.cn/',
    platformAccess: 'Login-gated; no anonymous data endpoint.',
    catalogVersion: '5.0',
    catalogDate: '2026-10-28',
    catalogSource: 'https://cwe.mitre.org/data/xml/cwec_v5.0.xml.zip',
    catalogSha256: 'abc',
  },
  counts: {
    catalogEntries: 3,
    groupings: 2,
    views: 2,
    formalized: 2,
    parentProofs: 1,
    view1000ListedMembers: 2,
    view1003ListedMembers: 1,
    cweModules: 3,
    modModules: 1,
    adapterModules: 1,
    runnerModules: 1,
    coreModules: 1,
    theoryModules: 1,
    exampleModules: 1,
    testModules: 1,
  },
  views: [
    {
      id: 1000,
      name: 'Comprehensive CWE Dictionary',
      type: 'View',
      status: 'Stable',
      members: 2,
      url: 'https://example.com',
    },
    { id: 1003, name: 'Software Weaknesses', type: 'View', status: 'Stable', members: 1, url: 'https://example.com' },
  ],
  weaknessIndex: [weakness('CWE-284', 'Improper Access Control'), weakness('CWE-999', 'Unformalized', false)],
  documented: { kernel: 'Lean 4.19.0', claims: '860 formalized', adapters: '12 families', soundness: 'conditional' },
  notes: ['Metadata-only mirror.'],
};

const PROOFS: VulnologyProofFile = {
  generatedAt: INDEX.generatedAt,
  upstream: INDEX.upstream,
  count: 1,
  proofs: [
    {
      child: 'CWE-269',
      parent: 'CWE-284',
      views: [1000],
      transfers: 1,
      boundaries: 1,
      transferNames: ['T3'],
      url: 'https://example.com',
    },
  ],
};

describe('vulnology manifest', () => {
  beforeEach(() => _resetVulnologyCacheForTests());

  it('loads the index from ASSETS and caches it', async () => {
    const assets = mockAssets({ '/data/vulnology/index.json': INDEX });
    expect(await loadVulnologyIndex(assets)).toEqual(INDEX);
    expect(await loadVulnologyIndex(assets)).toEqual(INDEX);
    expect(vulnologyCacheStats().indexLoaded).toBe(true);
  });

  it('throws a useful message when the index is missing', async () => {
    await expect(loadVulnologyIndex(mockAssets({}))).rejects.toThrow(/build-vulnology-manifest\.mjs/);
  });

  it('filters weaknesses by query, status and formalised flag', () => {
    expect(filterVulnologyWeaknesses(INDEX, { q: 'access' })).toHaveLength(1);
    expect(filterVulnologyWeaknesses(INDEX, { formalized: false })).toHaveLength(1);
    expect(filterVulnologyWeaknesses(INDEX, { status: 'stable', limit: 1 })).toHaveLength(1);
    expect(getVulnologyWeaknessFromIndex(INDEX, '284')?.id).toBe('CWE-284');
  });

  it('loads per-weakness bodies with an LRU cache and rejects bad ids', async () => {
    const assets = mockAssets({
      '/data/vulnology/weaknesses/CWE-284.json': weakness('CWE-284', 'Improper Access Control'),
    });
    expect((await getVulnologyWeakness(assets, '284'))?.formalized).toBe(true);
    await getVulnologyWeakness(assets, 'CWE-284');
    expect(vulnologyCacheStats().bodyHits).toBe(1);
    expect(await getVulnologyWeakness(assets, 'not-an-id')).toBeNull();
    expect(await getVulnologyWeakness(assets, 'CWE-999')).toBeNull();
  });

  it('loads proofs and views with filters', async () => {
    const assets = mockAssets({ '/data/vulnology/proofs.json': PROOFS });
    const proofs = await loadVulnologyProofs(assets);
    expect(proofs?.count).toBe(1);
    expect(filterVulnologyProofs(proofs!, { child: 'cwe-269' })).toHaveLength(1);
    expect(filterVulnologyProofs(proofs!, { view: 1003 })).toHaveLength(0);
    expect(filterVulnologyViews(INDEX, { q: 'software' })[0]?.id).toBe(1003);
  });

  it('resets all caches for tests', async () => {
    await loadVulnologyIndex(mockAssets({ '/data/vulnology/index.json': INDEX }));
    _resetVulnologyCacheForTests();
    expect(vulnologyCacheStats()).toMatchObject({ indexLoaded: false, bodies: 0, bodyHits: 0 });
  });
});
