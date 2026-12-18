#!/usr/bin/env node
/**
 * Offline tests for the Cantina Intel Atom mirror. The upstream title string is
 * the fragile part (it carries id / repo / severity / status in one line), so
 * the parsers are pinned here with inline fixtures — no network calls.
 *
 * Run: node --test scripts/sync-cantina.test.mjs
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { buildDataset, parseAdvisoryTitle, parseAtomFeed } from './sync-cantina.mjs';

const entry = (id, title, updated, link, category = 'new', summary = 'New, posted by its maintainers.') => `
<entry>
  <id>urn:cantina-intel:change:${id}</id>
  <title>${title}</title>
  <updated>${updated}</updated>
  <link href="https://intel.cantina.security/advisories/${title.match(/GHSA-[\w-]+/)?.[0] ?? 'GHSA-unknown'}.md"/>
  <category term="${category}"/>
  <summary>${summary}</summary>
</entry>`;

const FEED = `<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
<id>https://intel.cantina.security/feeds/early.atom</id>
<title>Cantina Intel: early warning</title>
<updated>2026-12-18T03:01:25Z</updated>
<link rel="self" href="https://intel.cantina.security/feeds/early.atom"/>
<author><name>Cantina</name></author>
${entry(214786, 'GHSA-x2cc-vq3q-2h3f github.com/lxc/incus/v7/cmd/incusd: medium, maintainer-published', '2026-12-18T03:01:25Z', '')}
${entry(214785, 'GHSA-q3xj-2226-c9wr: high, reviewed', '2026-12-18T03:01:24Z', '')}
${entry(214784, 'CVE-2026-1234 acme/widget &amp; co: critical, exploited', '2026-12-18T03:01:20Z', '')}
${entry(214783, 'not an advisory: medium, maintainer-published', '2026-12-18T03:01:19Z', '')}
</feed>`;

test('parseAdvisoryTitle splits id, repository, severity and upstream status', () => {
  assert.deepEqual(parseAdvisoryTitle('GHSA-x2cc-vq3q-2h3f github.com/lxc/incus: medium, maintainer-published'), {
    id: 'GHSA-X2CC-VQ3Q-2H3F',
    repository: 'github.com/lxc/incus',
    severity: 'medium',
    status: 'maintainer-published',
    cves: [],
  });
  assert.deepEqual(parseAdvisoryTitle('GHSA-q3xj-2226-c9wr: high, reviewed'), {
    id: 'GHSA-Q3XJ-2226-C9WR',
    repository: '',
    severity: 'high',
    status: 'reviewed',
    cves: [],
  });
});

test('parseAdvisoryTitle keeps CVE ids from the title and maps unknown statuses', () => {
  const parsed = parseAdvisoryTitle('CVE-2026-1234 acme/widget: critical, exploited');
  assert.equal(parsed.id, 'CVE-2026-1234');
  assert.deepEqual(parsed.cves, ['CVE-2026-1234']);
  assert.equal(parsed.status, 'exploited');
  assert.equal(parseAdvisoryTitle('GHSA-aaaa-bbbb-cccc x: low, something-new').status, 'unknown');
});

test('parseAdvisoryTitle rejects a title with no advisory id', () => {
  assert.equal(parseAdvisoryTitle('not an advisory: medium, maintainer-published'), null);
});

test('parseAtomFeed reads real titles, dates, links and change ids', () => {
  const rows = parseAtomFeed(FEED, { feedId: 'early', ecosystem: null });
  assert.equal(rows.length, 3);
  assert.deepEqual(rows.map((r) => r.id), [
    'GHSA-X2CC-VQ3Q-2H3F',
    'GHSA-Q3XJ-2226-C9WR',
    'CVE-2026-1234',
  ]);
  assert.equal(rows[0].change, 214786);
  assert.equal(rows[0].severity, 'medium');
  assert.equal(rows[0].published, '2026-12-18T03:01:25Z');
  assert.equal(rows[0].url, 'https://intel.cantina.security/advisories/GHSA-x2cc-vq3q-2h3f.md');
  assert.equal(rows[0].category, 'new');
  assert.deepEqual(rows[0].feeds, ['early']);
  assert.deepEqual(rows[0].ecosystems, []);
  assert.equal(rows[2].severity, 'critical');
  assert.equal(rows[2].status, 'exploited');
});

test('parseAtomFeed tags ecosystem feeds, dedupes within a feed and caps at 50', () => {
  const npm = parseAtomFeed(FEED, { feedId: 'npm', ecosystem: 'npm' });
  assert.deepEqual(npm[0].ecosystems, ['npm']);
  assert.deepEqual(npm[0].feeds, ['npm']);

  const dup = FEED.replace('GHSA-q3xj-2226-c9wr:', 'GHSA-x2cc-vq3q-2h3f:');
  assert.equal(parseAtomFeed(dup, { feedId: 'early' }).length, 2);

  const many = Array.from({ length: 60 }, (_, i) =>
    entry(300000 + i, `GHSA-aaaa-bbbb-cc${String(i).padStart(2, '0')} repo: low, reviewed`,
      '2026-12-18T00:00:00Z', '')
  ).join('\n');
  assert.equal(parseAtomFeed(`<feed>${many}</feed>`, { feedId: 'all' }).length, 50);
});

test('parseAtomFeed fails closed on non-string input', () => {
  assert.deepEqual(parseAtomFeed(undefined), []);
});

test('buildDataset merges overlap across feeds, sorts newest first and keeps stats', () => {
  const early = parseAtomFeed(FEED, { feedId: 'early' });
  const all = parseAtomFeed(FEED, { feedId: 'all' });
  const npm = parseAtomFeed(FEED, { feedId: 'npm', ecosystem: 'npm' });
  const feeds = [
    { id: 'early', label: 'Early warning', url: 'x', count: early.length, ok: true },
    { id: 'all', label: 'All changes', url: 'x', count: all.length, ok: true },
    { id: 'npm', label: 'npm', url: 'x', count: npm.length, ok: true },
  ];
  const data = buildDataset(feeds, [...early, ...all, ...npm], '2026-12-18T04:00:00Z');
  assert.equal(data.count, 3);
  assert.equal(data.generatedAt, '2026-12-18T04:00:00Z');
  assert.equal(data.items[0].id, 'GHSA-X2CC-VQ3Q-2H3F');
  assert.deepEqual(data.items[0].feeds, ['early', 'all', 'npm']);
  assert.deepEqual(data.items[0].ecosystems, ['npm']);
  assert.equal(data.stats.items, 3);
  assert.equal(data.stats.byFeed.all, 3);
  assert.equal(data.stats.byEcosystem.npm, 3);
  assert.equal(data.stats.byStatus.exploited, 1);
  assert.match(data.upstream.attribution, /No advisory text is vendored/);
  assert.equal(data.feeds.length, 3);
});

test('buildDataset caps the mirror at 300 advisories', () => {
  const rows = Array.from({ length: 400 }, (_, i) => ({
    id: `GHSA-AAAA-BBBB-${i}`, title: 'x', repository: '', severity: 'low', status: 'reviewed',
    cves: [], change: i, published: '2026-12-18T00:00:00Z', summary: '', url: 'https://example.com',
    category: 'new', feeds: ['all'], ecosystems: [],
  }));
  assert.equal(buildDataset([], rows).count, 300);
});
