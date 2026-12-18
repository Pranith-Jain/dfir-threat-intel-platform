#!/usr/bin/env node
/** Offline parser tests for the tic.sg advisory mirror. No network calls.
 * Run: node --test scripts/sync-ticsg.test.mjs
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { buildDataset, parseAdvisory, parseCatalog, parseRss } from './sync-ticsg.mjs';

const CATALOG = {
  site: 'https://tic.sg',
  advisories: [
    {
      slug: 'cve_2026_154269',
      title: 'Drupal Core `JSON:API` Module Missing Authorization (`CVE-2026-154269`)',
      summary: 'Active KEV — priority triage and patch.',
      type: 'vulnerability', tier: 'Critical', domain: 'Enterprise IT', version: '1.1',
      evaluated_date: '2026-12-17', published_at: '2026-12-18T02:43:27+00:00',
      cve_ids: ['CVE-2026-154269'], has_kev: true, max_cvss: 5.3, max_epss: 0.011,
      platforms: ['Sentinel KQL', 'Sigma'], attack_techniques: [{ technique_id: 'T1190' }],
      validation_status: 'Static Replay Verified',
      cves: [{ cve: 'CVE-2026-154269', tier: 'Critical', kev: true, epss: 0.011, cvss_score: 5.3, cvss_severity: 'Medium' }],
    },
    {
      slug: 'bad slug', title: 'invalid', tier: 'High', cve_ids: [], cves: [], platforms: [], attack_techniques: [],
    },
  ],
};

const RSS = `<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel>
  <title>Threat Intelligence Centre (tic.sg)</title>
  <item><title>Drupal Core JSON:API missing authorization</title>
    <link>https://tic.sg/advisories/cve_2026_154269/</link>
    <guid isPermaLink="true">https://tic.sg/advisories/cve_2026_154269/</guid>
    <pubDate>Fri, 18 Dec 2026 02:43:27 +0000</pubDate>
    <description>[Critical · Enterprise IT] Active KEV — priority triage &amp; patch.</description></item>
  <item><title>PLUME CASTLE campaign</title>
    <link>https://tic.sg/advisories/rss_thehackernews_2fec77c414/</link>
    <pubDate>Fri, 11 Dec 2026 15:30:01 +0000</pubDate>
    <description>[Campaign · Telco CII] SharePoint 0-day exploitation.</description></item>
</channel></rss>`;

test('parseCatalog projects a slim advisory and rejects invalid slugs', () => {
  const rows = parseCatalog(CATALOG);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].slug, 'cve_2026_154269');
  assert.equal(rows[0].tier, 'Critical');
  assert.equal(rows[0].hasKev, true);
  assert.equal(rows[0].maxCvss, 5.3);
  assert.deepEqual(rows[0].cveIds, ['CVE-2026-154269']);
  assert.deepEqual(rows[0].techniques, ['T1190']);
  assert.equal(rows[0].url, 'https://tic.sg/advisories/cve_2026_154269/');
  assert.equal(rows[0].cves[0].cve, 'CVE-2026-154269');
  assert.equal(rows[0].rss, null);
});

test('parseCatalog fails closed on malformed input', () => {
  assert.deepEqual(parseCatalog(null), []);
  assert.deepEqual(parseCatalog({ advisories: 'nope' }), []);
});

test('parseAdvisory rejects an entry with no title', () => {
  assert.equal(parseAdvisory({ slug: 'cve_2026_1', title: '' }), null);
});

test('parseRss reads link, slug, date and decoded description', () => {
  const rows = parseRss(RSS);
  assert.equal(rows.length, 2);
  assert.equal(rows[0].slug, 'cve_2026_154269');
  assert.equal(rows[0].published, 'Fri, 18 Dec 2026 02:43:27 +0000');
  assert.match(rows[0].description, /priority triage & patch/);
  assert.deepEqual(parseRss(undefined), []);
});

test('buildDataset merges RSS into catalog rows, keeps RSS-only posts and counts stats', () => {
  const d = buildDataset(parseCatalog(CATALOG), parseRss(RSS), '2026-12-18T04:00:00Z');
  assert.equal(d.generatedAt, '2026-12-18T04:00:00Z');
  assert.equal(d.count, 2);
  assert.equal(d.stats.rssItems, 2);
  assert.equal(d.stats.kev, 1);
  assert.equal(d.stats.byTier.Critical, 1);
  assert.equal(d.stats.byPlatform.Sigma, 1);
  assert.match(d.items[0].rss.description, /Active KEV/);
  const campaign = d.items.find((i) => i.slug === 'rss_thehackernews_2fec77c414');
  assert.equal(campaign.type, 'rss-only');
  assert.equal(campaign.hasKev, false);
  assert.deepEqual(campaign.cves, []);
  assert.match(d.upstream.attribution, /No detection-pack content, rules or IOC rows are vendored/);
});

test('buildDataset can survive a failed catalog using RSS alone', () => {
  const d = buildDataset([], parseRss(RSS));
  assert.equal(d.count, 2);
  assert.equal(d.stats.kev, 0);
});

test('buildDataset caps at 200 advisories', () => {
  const rows = Array.from({ length: 250 }, (_, i) => ({ slug: `cve_2026_${i}`, title: 'x', published: '2026-12-18', cves: [], platforms: [], techniques: [] }));
  assert.equal(buildDataset(rows, []).count, 200);
});
