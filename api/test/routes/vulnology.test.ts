/** Route tests for the Vulnology metadata mirror. */
import { describe, it, expect, afterEach } from 'vitest';
import { Hono } from 'hono';
import type { Env } from '../../src/env';
import { vulnologyRouter } from '../../src/routes/vulnology-edge-tools';
import { _resetVulnologyCacheForTests } from '../../src/lib/vulnology-manifest';

const UPSTREAM = {
  repo: 'https://github.com/chainreactors/vulnology',
  licence: 'PolyForm Noncommercial License 1.0.0',
  platform: 'https://cyber.chainreactors.cn/',
  platformAccess: 'Login-gated',
  catalogVersion: '5.0',
  catalogDate: '2026-10-28',
  catalogSource: 'https://cwe.mitre.org/data/xml/cwec_v5.0.xml.zip',
  catalogSha256: 'abc',
};

const mkWeakness = (id: string, name: string, formalized: boolean) => ({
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
  module: formalized ? 'Vulnology.CWE.X' : null,
  url: `https://cyber.chainreactors.cn/#/vuln/${id}`,
  sourceUrl: `https://github.com/chainreactors/vulnology/blob/main/Vulnology/CWE/${id}.lean`,
});

const INDEX = {
  generatedAt: '2026-12-13T00:00:00.000Z',
  upstream: UPSTREAM,
  counts: {
    catalogEntries: 2,
    groupings: 1,
    views: 1,
    formalized: 1,
    parentProofs: 1,
    view1000ListedMembers: 1,
    view1003ListedMembers: 1,
    cweModules: 2,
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
      members: 1,
      url: 'https://example.com',
    },
  ],
  weaknessIndex: [mkWeakness('CWE-284', 'Improper Access Control', true), mkWeakness('CWE-999', 'Other', false)],
  documented: { kernel: 'Lean 4.19.0', claims: '860', adapters: '12', soundness: 'conditional' },
  notes: ['Metadata-only mirror.'],
};

const PROOFS = {
  generatedAt: INDEX.generatedAt,
  upstream: UPSTREAM,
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

function env(): Env {
  return {
    ASSETS: {
      fetch: async (req: Request) => {
        const path = new URL(req.url).pathname;
        const data = path.includes('/proofs.json')
          ? PROOFS
          : path.includes('/weaknesses/')
            ? mkWeakness('CWE-284', 'Improper Access Control', true)
            : INDEX;
        return new Response(JSON.stringify(data), { headers: { 'content-type': 'application/json' } });
      },
    },
  } as unknown as Env;
}

function app(): Hono<{ Bindings: Env }> {
  const a = new Hono<{ Bindings: Env }>();
  a.route('/api/v1', vulnologyRouter);
  return a;
}

describe('Vulnology routes', () => {
  afterEach(() => _resetVulnologyCacheForTests());

  it('serves the index with licence and platform facts', async () => {
    const res = await app().request('/api/v1/vulnology/', {}, env());
    expect(res.status).toBe(200);
    const body = (await res.json()) as { counts: { formalized: number }; upstream: { licence: string } };
    expect(body.counts.formalized).toBe(1);
    expect(body.upstream.licence).toContain('PolyForm');
  });

  it('filters weaknesses by status and formalized flag', async () => {
    const a = app();
    const filtered = await a.request('/api/v1/vulnology/weaknesses?formalized=false', {}, env());
    expect(((await filtered.json()) as { count: number }).count).toBe(1);
    const searched = await a.request('/api/v1/vulnology/weaknesses?q=access', {}, env());
    expect(((await searched.json()) as { count: number }).count).toBe(1);
  });

  it('serves per-weakness bodies and 404s unknown ids', async () => {
    const a = app();
    expect((await a.request('/api/v1/vulnology/weaknesses/CWE-284', {}, env())).status).toBe(200);
    expect((await a.request('/api/v1/vulnology/weaknesses/nope', {}, env())).status).toBe(404);
  });

  it('serves views, proofs and stats', async () => {
    const a = app();
    const views = await a.request('/api/v1/vulnology/views?q=software', {}, env());
    expect(((await views.json()) as { count: number }).count).toBe(0);
    const proofs = await a.request('/api/v1/vulnology/proofs?child=cwe-269', {}, env());
    expect(((await proofs.json()) as { returned: number }).returned).toBe(1);
    const stats = await a.request('/api/v1/vulnology/stats', {}, env());
    expect(((await stats.json()) as { counts: { parentProofs: number } }).counts.parentProofs).toBe(1);
  });
});
