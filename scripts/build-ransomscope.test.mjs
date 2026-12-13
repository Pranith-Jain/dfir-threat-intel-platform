import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decodeXml, parseRansomScopeChangelog, parseRansomScopeStix } from './build-ransomscope-manifest.mjs';

const stix = {
  objects: [
    { type: 'identity', id: 'identity--0', name: 'RansomScope', identity_class: 'organization' },
    { type: 'identity', id: 'identity--1', name: 'Acme Corp', identity_class: 'organization' },
    { type: 'intrusion-set', id: 'intrusion-set--1', name: 'Play', created: '2026-01-01T00:00:00Z', confidence: 90, external_references: [{ source_name: 'ransomscope', url: 'https://ransomscope.com/groups/play' }] },
    { type: 'threat-actor', id: 'threat-actor--1', name: 'ALPHV', aliases: ['BlackCat'], created: '2026-01-01T00:00:00Z' },
    { type: 'indicator', id: 'indicator--1', name: 'sha256: abc', pattern_type: 'stix', pattern: "[file:hashes.'SHA-256' = 'abc']", valid_from: '2026-01-02T00:00:00Z', labels: ['ransomware', 'sha256'], external_references: [{ source_name: 'ransomscope', url: 'https://ransomscope.com/iocs' }] },
    { type: 'indicator', id: 'indicator--2', name: 'Hunt w3wp', pattern_type: 'kql', pattern: 'DeviceProcessEvents | where ...', labels: ['detection', 'kql'] },
    { type: 'vulnerability', id: 'vulnerability--1', name: 'CVE-2026-0001', description: 'A flaw.', labels: ['linux', 'kernel'], external_references: [{ source_name: 'cve', url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-0001' }] },
    { type: 'attack-pattern', id: 'attack-pattern--1', name: 'Data Encrypted for Impact', kill_chain_phases: [{ phase_name: 'impact' }], external_references: [{ source_name: 'mitre-attack', external_id: 'T1486', url: 'https://attack.mitre.org/techniques/T1486/' }] },
    { type: 'sighting', id: 'sighting--1', sighting_of_ref: 'intrusion-set--1', where_sighted_refs: ['identity--1'], first_seen: '2025-06-01T00:00:00Z', count: 1 },
    { type: 'relationship', id: 'relationship--1', relationship_type: 'indicates', source_ref: 'indicator--1', target_ref: 'intrusion-set--1' },
    { type: 'relationship', id: 'relationship--2', relationship_type: 'detects', source_ref: 'indicator--2', target_ref: 'intrusion-set--1' },
    { type: 'relationship', id: 'relationship--3', relationship_type: 'uses', source_ref: 'intrusion-set--1', target_ref: 'attack-pattern--1' },
  ],
};

test('decodeXml strips CDATA, tags and entities', () => {
  assert.equal(decodeXml('<![CDATA[A &amp; B]]>\n <b>C</b>'), 'A & B C');
});

test('parseRansomScopeChangelog extracts RSS items', () => {
  const xml = `<?xml version="1.0"?><rss><channel>
    <item><title>[IOC] Test</title><link>https://ransomscope.com/changelog</link>
    <guid isPermaLink="false">ransomscope:1</guid><pubDate>Sun, 13 Dec 2026 01:00:00 GMT</pubDate>
    <category>ioc</category><description><![CDATA[Added 3 indicators.]]></description></item>
    <item><title>[CVE] Flaw</title><category>cve</category><description>x</description></item>
  </channel></rss>`;
  const out = parseRansomScopeChangelog(xml);
  assert.equal(out.length, 2);
  assert.equal(out[0].id, 'ransomscope:1');
  assert.equal(out[0].category, 'ioc');
  assert.match(out[0].summary, /Added 3 indicators/);
});

test('parseRansomScopeStix normalises objects and links groups', () => {
  const out = parseRansomScopeStix(stix);
  assert.deepEqual(out.counts, { groups: 2, victims: 1, iocs: 1, detections: 1, cves: 1, techniques: 1, relationships: 3, bundleObjects: 12 });
  assert.equal(out.groups.find((g) => g.slug === 'play').name, 'Play');
  assert.equal(out.iocs[0].type, 'sha256');
  assert.equal(out.iocs[0].groupName, 'Play');
  assert.equal(out.detections[0].ruleType, 'kql');
  assert.equal(out.cves[0].cveId, 'CVE-2026-0001');
  assert.equal(out.techniques[0].techniqueId, 'T1486');
  assert.deepEqual(out.techniques[0].usedBy, ['Play']);
  assert.equal(out.victims[0].groupName, 'Play');
  assert.equal(out.victims[0].firstSeen, '2025-06-01T00:00:00Z');
});

test('parseRansomScopeStix is empty-safe', () => {
  const out = parseRansomScopeStix({});
  assert.equal(out.counts.bundleObjects, 0);
  assert.deepEqual(out.groups, []);
});
