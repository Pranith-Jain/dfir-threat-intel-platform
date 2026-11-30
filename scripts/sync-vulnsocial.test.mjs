/** Offline parser tests for the VulnSocial RSC decision + hub mirror. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  balancedObject,
  balancedValue,
  extractArray,
  flightText,
  parseCvePage,
  parseDirectory,
  parseHubRows,
  parseHomeIds,
  parseSitemap,
} from './sync-vulnsocial.mjs';

const DECISION = {
  shareUrl: 'https://vulnsocial.com/cve/CVE-2026-1001',
  totalMentions: 42,
  totalDays: 5,
  topClassification: 'Disclosure',
  summary: { vendors: ['oracle'], products: ['jdk'], versions: ['17.0.1'] },
  cvssScore: 9.8,
  cvssSeverity: 'CRITICAL',
  cvssSource: 'Oracle',
  inCisaKev: true,
  kevDueDate: '2026-12-01',
  hasActiveExploitation: true,
  hasExploitCode: true,
  hasPoc: true,
  hasPatch: true,
  slaWindow: '< 24 hours',
  urgencyLabel: 'Emergency',
  directive: 'Patch immediately.',
  pocUrls: ['https://github.com/x/poc'],
  patchUrls: ['https://example.com/patch'],
};

/** Build a minimal RSC flight stream with one decision object. */
function page(cveId, decision = DECISION, plain = null, extras = {}) {
  const decisionProps = JSON.stringify({ variant: 'inline', cveId, ...decision }).slice(1, -1);
  const parts = [
    `["$","div",null,{"children":${JSON.stringify(plain)}}]`,
    `["$","$L1",null,{${decisionProps}}]`,
  ];
  for (const [key, value] of Object.entries(extras)) {
    parts.push(`["$","$L2",null,{"${key}":${JSON.stringify(value)}}]`);
  }
  return rsc(...parts);
}

/** Wrap flight strings in the script tags the upstream page emits. */
function rsc(...parts) {
  return `<script>self.__next_f.push([1,${JSON.stringify(parts.join(''))}]);</script>`;
}

test('flightText and balancedObject extract structured data without executing code', () => {
  const text = flightText(page('CVE-2026-1001'));
  assert.match(text, /CVE-2026-1001/);
  const at = text.lastIndexOf('{', text.indexOf('"cveId":"CVE-2026-1001"'));
  const obj = balancedObject(text, at);
  assert.equal(obj.cveId, 'CVE-2026-1001');
  assert.equal(obj.totalMentions, 42);
  assert.equal(balancedObject('{not json', 0), null);
});

test('balancedValue parses arrays and respects braces inside strings', () => {
  const text = '{"rows":[{"a":"x} y","b":[1,2]},{"a":"z"}]}';
  const at = text.indexOf('[');
  assert.deepEqual(balancedValue(text, at, '[', ']'), [
    { a: 'x} y', b: [1, 2] },
    { a: 'z' },
  ]);
  assert.equal(balancedValue(text, at + 1, '[', ']'), null);
});

test('parseCvePage maps the decision object and plain-English brief', () => {
  const body = parseCvePage(page('CVE-2026-1001', DECISION, 'Severity: Critical. Impact: RCE.'), 'CVE-2026-1001');
  assert.ok(body);
  assert.equal(body.urgency, 'Emergency');
  assert.equal(body.sla, '< 24 hours');
  assert.equal(body.inKev, true);
  assert.equal(body.activeExploitation, true);
  assert.equal(body.plainEnglish, 'Severity: Critical. Impact: RCE.');
  assert.deepEqual(body.vendors, ['oracle']);
  assert.equal(body.pocUrls[0], 'https://github.com/x/poc');
  assert.equal(body.directive, 'Patch immediately.');
});

test('parseCvePage captures detail-page timeline, CPE, artifacts, references and FAQ', () => {
  const extras = {
    days: [{ date: '2026-11-01', total_mentions: 7, poc_mentioned_or_linked: 2, exploit_tool_or_code_specified: 1, active_exploitation_reported: 3, patch_or_workaround_mentioned: 4 }],
    entries: [{ uri: 'cpe:2.3:a:oracle:jdk:*:*:*:*:*:*:*:*', vendor: 'oracle', product: 'jdk', version: '*' }],
    urlIndicators: [{ url: 'https://github.com/x/poc', indicators: { poc_mentioned_or_linked: 2 } }],
    nvdReferences: [{ url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-1001', source: 'nvd', tags: ['Vendor Advisory'] }],
    mainEntity: [{ name: 'Is it exploited?', acceptedAnswer: { text: 'Yes.' } }],
  };
  const body = parseCvePage(page('CVE-2026-1001', DECISION, null, extras), 'CVE-2026-1001');
  assert.equal(body.timeline[0].mentions, 7);
  assert.equal(body.timeline[0].active, 3);
  assert.equal(body.cpe[0].product, 'jdk');
  assert.equal(body.artifacts[0].indicators.poc_mentioned_or_linked, 2);
  assert.equal(body.references[0].source, 'nvd');
  assert.equal(body.faq[0].answer, 'Yes.');
});

test('parseCvePage returns null when the page has no matching decision', () => {
  assert.equal(parseCvePage('<html></html>', 'CVE-2026-1001'), null);
  assert.equal(parseCvePage(page('CVE-2026-1001'), 'CVE-2026-1002'), null);
});

test('parseHomeIds deduplicates CVE ids from the radar RSC', () => {
  const html =
    'self.__next_f.push([1,"CVE-2026-1001 and CVE-2026-1002"]);\n' +
    'self.__next_f.push([1,"CVE-2026-1001 again"]);';
  assert.deepEqual(parseHomeIds(html).sort(), ['CVE-2026-1001', 'CVE-2026-1002']);
});

test('parseHubRows extracts the full row array from a hub flight stream', () => {
  const rows = [
    { cve: 'CVE-2026-1001', count: 42, cvss_score: 9.8, in_cisa_kev: true, description: 'Example.' },
    { cve: 'CVE-2026-1002', count: 7, cvss_score: 5.5, in_cisa_kev: false },
  ];
  const html = rsc('["$","$L9",null,{"cves":' + JSON.stringify(rows) + ',"period":"30D"}]');
  assert.deepEqual(parseHubRows(html), rows);
  assert.deepEqual(extractArray(flightText(html), 'cves'), rows);
  assert.equal(parseHubRows('<html></html>').length, 0);
});

test('parseDirectory extracts briefs, vendors and industries metadata', () => {
  const posts = [{ slug: 'cve-2026-1001-example', title: 'Example', cveId: 'CVE-2026-1001', cveIds: [], tags: ['RCE'] }];
  const vendors = [{ vendor: 'oracle', displayName: 'Oracle', cve_count: 12, mention_count: 300 }];
  // Upstream publishes a count here (e.g. 42), not an array of CVE ids.
  const industries = [{ industry: 'Healthcare', slug: 'healthcare', trending_cves_30d: 42 }];
  assert.deepEqual(parseDirectory(rsc(`["$","$L1",null,{"posts":${JSON.stringify(posts)}}]`), 'posts'), posts);
  assert.deepEqual(parseDirectory(rsc(`["$","$L1",null,{"vendors":${JSON.stringify(vendors)}}]`), 'vendors'), vendors);
  assert.deepEqual(parseDirectory(rsc(`["$","$L1",null,{"industries":${JSON.stringify(industries)}}]`), 'industries'), industries);
});

test('parseSitemap mirrors CVE permalinks with lastmod but ignores other urls', () => {
  const xml = `<?xml version="1.0"?>
<urlset>
  <url><loc>https://vulnsocial.com/</loc><lastmod>2026-11-30</lastmod></url>
  <url><loc>https://vulnsocial.com/blog/example</loc><lastmod>2026-11-27</lastmod></url>
  <url><loc>https://vulnsocial.com/cve/CVE-2026-1001</loc><lastmod>2026-11-29</lastmod></url>
  <url><loc>https://vulnsocial.com/cve/CVE-2024-10441</loc></url>
</urlset>`;
  assert.deepEqual(parseSitemap(xml), [
    { id: 'CVE-2026-1001', lastmod: '2026-11-29' },
    { id: 'CVE-2024-10441', lastmod: null },
  ]);
});
