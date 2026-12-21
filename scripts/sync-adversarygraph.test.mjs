#!/usr/bin/env node
/**
 * Offline tests for the 1200km / AdversaryGraph metadata-only mirror builder.
 * The upstream page markup is the fragile part, so each parser is pinned with
 * a small inline fixture. No network calls.
 *
 * Run: node --test scripts/sync-adversarygraph.test.mjs
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { buildDataset, parseDocSites, parseGuides, parseRepos, parseResearch } from './sync-adversarygraph.mjs';

const HTML = `
<section class="lab-group" id="selected-research">
  <div class="selected-research-grid">
    <article class="doc-card">
      <h3 id="desert-hydra">Operation Desert Hydra</h3>
      <p class="research-question">Question: How can MuddyWater reporting be converted?</p>
      <dl class="research-facts"><div><dt>Method</dt><dd>Phased public-source analysis</dd></div></dl>
      <div class="doc-card-links"><a class="doc-primary" href="/operation-desert-hydra/">Read study →</a></div>
    </article>
  </div>
</section>
<section class="lab-group" id="docusaurus-sites">
  <div class="doc-grid">
    <div class="doc-card">
      <p class="doc-card-eyebrow">Maintained · Field Guide</p>
      <p class="doc-card-title">CTI Analyst Field Manual</p>
      <p class="doc-card-desc">80+ pages of tradecraft.</p>
      <div class="doc-card-links"><a class="doc-primary" href="/cti-analyst-field-manual/">Open →</a></div>
    </div>
    <div class="doc-card">
      <p class="doc-card-title">CTI as a Code</p>
      <p class="doc-card-desc">Methodology.</p>
      <div class="doc-card-links"><a class="doc-primary" href="/CTI_as_a_Code/">Open →</a></div>
    </div>
  </div>
</section>
<section class="lab-group" id="git-repos">
  <div class="lab-row">
    <div class="lab-meta">
      <span class="lab-name"><a href="https://github.com/anpa1200/CTI_as_a_Code">CTI_as_a_Code</a></span>
      <div class="lab-badges"><span class="chip">lab</span></div>
    </div>
    <div class="lab-body">
      <p class="lab-desc">Full CTI analyst lab.</p>
      <div class="lab-links"><a href="https://github.com/anpa1200/CTI_as_a_Code">github</a></div>
    </div>
  </div>
  <div class="lab-row">
    <div class="lab-meta"><span class="lab-name">Private Tool</span></div>
    <div class="lab-body">
      <p class="lab-desc">Private repo.</p>
      <div class="lab-links"><span class="lab-private">Private repo — available on request</span></div>
    </div>
  </div>
</section>
<section class="lab-group" id="actor-research">
  <div class="group-header"><h2 class="group-title" id="actor-research-and-profiles">Actor Research &amp; Profiles</h2></div>
  <div class="guide-grid"><div class="guide-list">
    <div class="guide-item">
      <a class="guide-title" href="/articles/read/handala/">CTI Research: Handala Hack Group</a>
      <p class="guide-desc">Full actor profile.</p>
      <div class="guide-tags"><span class="guide-tag red">hacktivist</span><span class="guide-tag">Iran-linked</span></div>
    </div>
  </div></div>
</section>
`;

const FACTS = JSON.stringify({
  facts: {
    'site.name': { value: '1200km Security Research' },
    'site.description': { value: 'Security research and practical CTI-to-detection engineering.' },
    'identity.person_name': { value: 'Andrey Pautov' },
    'identity.location': { value: { locality: 'Tel Aviv', country: 'IL' } },
    'adversarygraph.product_name': { value: 'AdversaryGraph' },
    'adversarygraph.development_version': { value: '8.1.2' },
    'adversarygraph.repository_url': { value: 'https://github.com/anpa1200/adversarygraph' },
    'adversarygraph.documentation_url': { value: 'https://1200km.com/adversarygraph-docs/' },
    'adversarygraph.license': { value: { name: 'AdversaryGraph Personal Use License', url: 'https://example.com/L' } },
    'products.public_attack_workspace': {
      value: {
        name: 'Threat Matrix',
        canonical_url: 'https://1200km.com/threat-matrix/',
        relationship: 'Public AdversaryGraph Light web workspace',
        superseded_aliases: ['AdversaryGraph Web'],
      },
    },
    'content.threat_matrix_technique_pages': { value: 722, verified_at: '2026-10-19' },
    'content.threat_matrix_actor_pages': { value: 179 },
    'content.threat_matrix_entity_pages': { value: 901 },
    'products.portfolio_registry': { value: [{ name: 'AdversaryGraph', type: 'flagship platform', status: 'maintained', canonical_url: 'https://1200km.com/adversarygraph/' }] },
  },
});

const CAPS = JSON.stringify({
  version: '4.0.0',
  public_web: ['ATT&CK and ATLAS exploration'],
  self_hosted_docker: ['Reviewed RSS collection'],
  links: { repository: 'https://github.com/anpa1200/adversarygraph' },
});

test('parseResearch extracts title, question, facts and links', () => {
  const rows = parseResearch(HTML);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].id, 'desert-hydra');
  assert.equal(rows[0].title, 'Operation Desert Hydra');
  assert.equal(rows[0].question, 'How can MuddyWater reporting be converted?');
  assert.equal(rows[0].facts.Method, 'Phased public-source analysis');
  assert.equal(rows[0].links[0].url, 'https://1200km.com/operation-desert-hydra/');
  assert.equal(rows[0].links[0].primary, true);
});

test('parseDocSites reads every doc card in the documentation section', () => {
  const rows = parseDocSites(HTML);
  assert.equal(rows.length, 2);
  assert.equal(rows[0].title, 'CTI Analyst Field Manual');
  assert.equal(rows[1].title, 'CTI as a Code');
});

test('parseRepos reads public links and marks private repos', () => {
  const rows = parseRepos(HTML);
  assert.equal(rows.length, 2);
  assert.equal(rows[0].name, 'CTI_as_a_Code');
  assert.equal(rows[0].url, 'https://github.com/anpa1200/CTI_as_a_Code');
  assert.equal(rows[0].private, false);
  assert.equal(rows[1].name, 'Private Tool');
  assert.equal(rows[1].private, true);
});

test('parseGuides groups items by section heading and decodes entities', () => {
  const rows = parseGuides(HTML);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].section, 'Actor Research & Profiles');
  assert.equal(rows[0].title, 'CTI Research: Handala Hack Group');
  assert.deepEqual(rows[0].tags, ['hacktivist', 'Iran-linked']);
  assert.equal(rows[0].url, 'https://1200km.com/articles/read/handala/');
});

test('buildDataset composes product facts, threat matrix counts and licence boundary', () => {
  const data = buildDataset({ siteFactsJson: FACTS, capabilitiesJson: CAPS, ctiHtml: HTML });
  assert.equal(data.site.author, 'Andrey Pautov');
  assert.equal(data.site.location, 'Tel Aviv, IL');
  assert.equal(data.adversarygraph.latestRelease, '8.1.2');
  assert.equal(data.adversarygraph.license.name, 'AdversaryGraph Personal Use License');
  assert.deepEqual(data.adversarygraph.capabilities.publicWeb, ['ATT&CK and ATLAS exploration']);
  assert.equal(data.threatMatrix.name, 'Threat Matrix');
  assert.equal(data.threatMatrix.techniquePages, 722);
  assert.equal(data.threatMatrix.entityPages, 901);
  assert.match(data.upstream.siteLicense, /No reuse licence/);
  assert.deepEqual(data.counts, { research: 1, docs: 2, repos: 2, guides: 1 });
});
