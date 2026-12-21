/** Route tests for the 1200km / AdversaryGraph metadata-only mirror. */
import { describe, it, expect, afterEach } from 'vitest';
import { Hono } from 'hono';
import type { Env } from '../../src/env';
import { adversaryGraphRouter } from '../../src/routes/adversarygraph-edge-tools';
import { _resetAdversaryGraphCacheForTests } from '../../src/lib/adversarygraph-manifest';

const INDEX = {
  generatedAt: '2026-12-21T00:00:00.000Z',
  upstream: {
    site: 'https://1200km.com',
    siteRepo: 'https://github.com/anpa1200/anpa1200.github.io',
    siteLicense: 'No reuse licence (all rights reserved) — metadata + deep links only.',
    adversaryGraphRepo: 'https://github.com/anpa1200/adversarygraph',
    adversaryGraphLicense: 'AdversaryGraph Personal Use License',
    docsUrl: 'https://1200km.com/adversarygraph-docs/',
    threatMatrixUrl: 'https://1200km.com/threat-matrix/',
    ctiUrl: 'https://1200km.com/cti.html',
  },
  site: {
    name: '1200km Security Research',
    description: 'Security research',
    author: 'Andrey Pautov',
    jobTitle: 'Associate Director',
    employer: 'Novartis',
    location: 'Tel Aviv, IL',
  },
  adversarygraph: {
    name: 'AdversaryGraph',
    latestRelease: '8.1.2',
    latestReleaseTag: 'v8.1.2',
    releasePublishedAt: '2026-12-15',
    operatingSystem: 'Self-hosted / Web / Docker',
    repositoryUrl: 'https://github.com/anpa1200/adversarygraph',
    documentationUrl: 'https://1200km.com/adversarygraph-docs/',
    license: { name: 'AdversaryGraph Personal Use License', url: 'https://example.com/license' },
    capabilities: { version: '4.0.0', publicWeb: ['ATT&CK exploration'], selfHostedDocker: ['RSS'], links: {} },
    boundary: 'Public read-only workspace.',
  },
  threatMatrix: {
    name: 'Threat Matrix',
    alias: 'AdversaryGraph Light',
    url: 'https://1200km.com/threat-matrix/',
    relationship: 'Public AdversaryGraph Light web workspace',
    supersededAliases: ['AdversaryGraph Web'],
    frameworks: ['Enterprise', 'Mobile', 'ICS', 'ATLAS'],
    techniquePages: 722,
    actorPages: 179,
    entityPages: 901,
    verifiedAt: '2026-10-19',
    dataModel: 'static browser JSON (no server API, no runtime upstream hop)',
  },
  portfolio: [
    { name: 'AdversaryGraph', type: 'flagship platform', status: 'maintained', canonical_url: 'https://1200km.com/adversarygraph/' },
  ],
  research: [
    {
      id: 'desert-hydra',
      title: 'Operation Desert Hydra',
      url: 'https://1200km.com/cti.html#desert-hydra',
      question: 'How can MuddyWater reporting become a traceable workflow?',
      facts: { Method: 'Phased public-source analysis' },
      links: [{ label: 'Read', url: 'https://1200km.com/operation-desert-hydra/', primary: true }],
    },
    {
      id: 'ai-study',
      title: 'AI in Cyberattacks: Statistical CTI Study',
      url: 'https://1200km.com/cti.html#ai-study',
      question: 'Where does public reporting concentrate?',
      facts: { Method: 'Literature corpus' },
      links: [],
    },
  ],
  docs: [
    { eyebrow: 'Maintained', title: 'CTI Analyst Field Manual', description: '80+ pages', links: [] },
  ],
  repos: [
    { name: 'CTI_as_a_Code', url: 'https://github.com/anpa1200/CTI_as_a_Code', private: false, description: 'Lab', tags: ['lab'], links: [] },
  ],
  guides: [
    { section: 'Actor Research & Profiles', title: 'Handala Hack Group', url: 'https://example.com/h', description: 'Actor profile', tags: ['hacktivist'] },
    { section: 'Detection Engineering', title: 'Endpoint Threat Hunting', url: 'https://example.com/e', description: 'Hunt playbooks', tags: ['Windows'] },
  ],
  counts: { research: 2, docs: 1, repos: 1, guides: 2 },
};

function env(): Env {
  return {
    ASSETS: {
      fetch: async () =>
        new Response(JSON.stringify(INDEX), { headers: { 'content-type': 'application/json' } }),
    },
  } as unknown as Env;
}

function app(): Hono<{ Bindings: Env }> {
  const a = new Hono<{ Bindings: Env }>();
  a.route('/api/v1', adversaryGraphRouter);
  return a;
}

describe('AdversaryGraph / 1200km routes', () => {
  afterEach(() => _resetAdversaryGraphCacheForTests());

  it('serves the full metadata index', async () => {
    const res = await app().request('/api/v1/adversarygraph/', {}, env());
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      adversarygraph: { latestRelease: string };
      threatMatrix: { techniquePages: number };
      upstream: { siteLicense: string };
    };
    expect(body.adversarygraph.latestRelease).toBe('8.1.2');
    expect(body.threatMatrix.techniquePages).toBe(722);
    expect(body.upstream.siteLicense).toContain('No reuse licence');
  });

  it('filters research by keyword', async () => {
    const res = await app().request('/api/v1/adversarygraph/research?q=muddywater', {}, env());
    const body = (await res.json()) as { total: number; returned: number; research: Array<{ id: string }> };
    expect(body.total).toBe(2);
    expect(body.returned).toBe(1);
    expect(body.research[0]?.id).toBe('desert-hydra');
  });

  it('filters guides by section and lists sections', async () => {
    const res = await app().request('/api/v1/adversarygraph/guides?section=Detection%20Engineering', {}, env());
    const body = (await res.json()) as {
      total: number;
      returned: number;
      sections: string[];
      guides: Array<{ title: string }>;
    };
    expect(body.total).toBe(2);
    expect(body.returned).toBe(1);
    expect(body.guides[0]?.title).toBe('Endpoint Threat Hunting');
    expect(body.sections).toContain('Actor Research & Profiles');
  });

  it('returns capability lists, stats and licence boundary', async () => {
    const caps = (await (await app().request('/api/v1/adversarygraph/capabilities', {}, env())).json()) as {
      adversarygraph: { capabilities: { publicWeb: string[] } };
    };
    expect(caps.adversarygraph.capabilities.publicWeb).toEqual(['ATT&CK exploration']);

    const stats = (await (await app().request('/api/v1/adversarygraph/stats', {}, env())).json()) as {
      counts: { research: number };
      licenceBoundary: string;
    };
    expect(stats.counts.research).toBe(2);
    expect(stats.licenceBoundary).toContain('No reuse licence');
  });
});
