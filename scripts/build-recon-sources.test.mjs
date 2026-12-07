import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  parseAssetDiscovery,
  parseArtexPot,
  parseAtomFeed,
  parseMaxintelLlms,
  parseOffensiveAgencyEndpoints,
  parseOffensiveAiIntelArticles,
  parseOsintLink,
  parseScanmalwareIndex,
  parseVulnlookupDashboards,
  parseAitmpl,
} from './build-recon-sources.mjs';

test('parseAssetDiscovery reads CC0 categories and bullets', () => {
  const md = [
    '## [↑](#contents)Domain / Subdomain Discovery',
    '- [SubFinder](https://github.com/subfinder/subfinder): Subdomain discovery tool',
    '- [Nslookup](https://example.com/nslookup): DNS utility',
    '',
    '## [↑](#contents)Email Discovery',
    '- [Hunter](https://hunter.io/): Email search for a domain',
  ].join('\n');
  const { categories, entries } = parseAssetDiscovery(md);
  assert.deepEqual(categories, ['Domain / Subdomain Discovery', 'Email Discovery']);
  assert.equal(entries.length, 3);
  assert.equal(entries[0].name, 'SubFinder');
  assert.equal(entries[0].category, 'Domain / Subdomain Discovery');
  assert.match(entries[0].description, /Subdomain discovery/);
  assert.equal(entries[2].category, 'Email Discovery');
});

test('parseAtomFeed extracts detection entries', () => {
  const xml = `<feed><entry><title>An agent &amp; a trap</title><link rel="alternate" type="text/html" href="https://ai-honeypot.reworr.com/detections/x"/><updated>2026-12-06T00:00:00Z</updated><summary>Caught hunting keys.</summary></entry></feed>`;
  const out = parseAtomFeed(xml);
  assert.equal(out.length, 1);
  assert.equal(out[0].title, 'An agent & a trap');
  assert.equal(out[0].date, '2026-12-06');
  assert.match(out[0].summary, /hunting keys/);
});

test('parseOsintLink groups links under headings', () => {
  const html = `<h2>General Search</h2><ul><li><a href="https://google.com/">Google</a></li><li><a href="https://bing.com/">Bing</a></li></ul><h3>Image Search</h3><a href="https://images.google.com/">Google Images</a>`;
  const { categories, entries } = parseOsintLink(html);
  assert.deepEqual(categories, ['General Search', 'Image Search']);
  assert.equal(entries.length, 3);
  assert.equal(entries[2].category, 'Image Search');
});

test('parseMaxintelLlms keeps names/URLs/categories, drops descriptions', () => {
  const txt = [
    '## Tools — People & Identity',
    '- [Free People Search](https://maxintel.org/person.html): Search 73 sources at once.',
    '- [Not a tool](https://example.com/other.html): skipped',
  ].join('\n');
  const { tools } = parseMaxintelLlms(txt);
  assert.equal(tools.length, 1);
  assert.equal(tools[0].name, 'Free People Search');
  assert.equal(tools[0].category, 'Tools — People & Identity');
  assert.equal('description' in tools[0], false);
});

test('parseArtexPot reads honeypot table (name + class only)', () => {
  const md = [
    '| 1 | [The Unclonable Repository](honeypots/unclonable-repository) | trap prose stays upstream |',
    '| 3 | [The Billing SDK](honeypots/billing-sdk) | more prose |',
  ].join('\n');
  const out = parseArtexPot(md);
  assert.equal(out.length, 2);
  assert.equal(out[0].klass, 1);
  assert.match(out[1].url, /honeypots\/billing-sdk$/);
});

test('parseOffensiveAiIntelArticles decodes data-fields cards', () => {
  const fields = '{&quot;date&quot;:&quot;2026-12-05&quot;,&quot;category&quot;:&quot;agentic&quot;,&quot;evidence&quot;:&quot;observed&quot;,&quot;country&quot;:[&quot;US&quot;],&quot;sector&quot;:[&quot;Government&quot;],&quot;tool&quot;:[&quot;ARTEX&quot;]}';
  const html = `<article class="record research-card" data-fields="${fields}"><h3 class="record-title"><a href="https://www.ic3.gov/PSA/261205">Cyber Actors Use AI Agents</a></h3><p>body</p></article>`;
  const out = parseOffensiveAiIntelArticles(html);
  assert.equal(out.length, 1);
  assert.equal(out[0].date, '2026-12-05');
  assert.deepEqual(out[0].countries, ['US']);
  assert.deepEqual(out[0].tools, ['ARTEX']);
  assert.match(out[0].title, /Cyber Actors/);
});

test('API index parsers map endpoint catalogs', () => {
  const oa = parseOffensiveAgencyEndpoints({ endpoints: [{ path: '/api/v1/hosts', methods: ['GET'], summary: 'Hosts' }] });
  assert.equal(oa[0].path, '/api/v1/hosts');

  const sm = parseScanmalwareIndex({ version: '1.0.0', endpoints: { scan: '/api/v1/scan' }, features: ['f'] });
  assert.deepEqual(sm.endpoints, [{ name: 'scan', path: '/api/v1/scan' }]);

  const vl = parseVulnlookupDashboards({
    paths: { '/dashboards/{source}': { get: { parameters: [{ name: 'source', schema: { enum: ['cisa-kev', 'nvd'] } }] } } },
  });
  assert.deepEqual(vl, ['cisa-kev', 'nvd']);
});

test('parseAitmpl extracts component marketplace links', () => {
  const html = `<a href="/component/agents/security/security-auditor">x</a><a href="/component/commands/git-workflow/commit">y</a><a href="/agents">z</a>`;
  const out = parseAitmpl(html);
  assert.equal(out.length, 2);
  assert.equal(out[0].type, 'agents');
  assert.equal(out[0].name, 'Security Auditor');
});
