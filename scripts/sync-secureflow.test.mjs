#!/usr/bin/env node
/** Offline parser tests for the SecureFlow article mirror. No network calls.
 * Run: node --test scripts/sync-secureflow.test.mjs
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { buildDataset, parseArticles } from './sync-secureflow.mjs';

const PAYLOAD = {
  code: 200,
  total: 14727,
  data: [
    { id: 'a1', title: 'CVE-2026-154269 Drupal JSON:API auth bypass', link: 'https://xz.aliyun.com/news/1', name: '先知社区', category: 'community', published: '2026-12-18 05:29' },
    { id: 'a2', title: 'ZDI-26-1279: macOS USD OOB write', link: 'http://www.zerodayinitiative.com/advisories/ZDI-26-1279/', name: 'ZDI-vulnerabilities', category: 'blog', published: '2026-12-17 14:00' },
    { id: 'a3', title: 'Duplicate CVE-2025-29927 issue', link: 'https://hackerone.com/reports/1', name: 'Hackerone', category: 'BugBounty', published: '2026-12-17 12:00' },
  ],
};

test('parseArticles reads real titles, links, sources and CVE mentions', () => {
  const rows = parseArticles(PAYLOAD, '2026-12-18T00:00:00Z');
  assert.equal(rows.length, 3);
  assert.deepEqual(rows[0].cves, ['CVE-2026-154269']);
  assert.equal(rows[0].source, '先知社区');
  assert.equal(rows[0].category, 'community');
  assert.equal(rows[0].published, '2026-12-18 05:29');
  assert.equal(rows[0].generatedAt, '2026-12-18T00:00:00Z');
  assert.deepEqual(rows[1].cves, []);
});

test('parseArticles drops invalid rows, dedupes ids and caps at 300', () => {
  const bad = {
    ...PAYLOAD,
    data: [
      { id: '', title: 'no id', link: 'https://x.test/1' },
      { id: 'b1', title: 'no link', link: 'javascript:alert(1)' },
      ...Array.from({ length: 310 }, (_, i) => ({ id: `x${i}`, title: `CVE-2026-${100000 + i}`, link: `https://x.test/${i}` })),
    ],
  };
  const rows = parseArticles(bad);
  assert.equal(rows.length, 300);
  assert.equal(rows[0].id, 'x0');
});

test('parseArticles fails closed on a non-200 or malformed response', () => {
  assert.deepEqual(parseArticles({ code: 500, data: [] }), []);
  assert.deepEqual(parseArticles({ code: 200, data: null }), []);
  assert.deepEqual(parseArticles(undefined), []);
});

test('buildDataset pins provenance and counts categories/sources', () => {
  const d = buildDataset(parseArticles(PAYLOAD), 14727, '2026-12-18T00:00:00Z');
  assert.equal(d.generatedAt, '2026-12-18T00:00:00Z');
  assert.equal(d.count, 3);
  assert.equal(d.stats.totalUpstream, 14727);
  assert.equal(d.stats.withCves, 2);
  assert.equal(d.stats.byCategory.community, 1);
  assert.equal(d.stats.bySource.Hackerone, 1);
  assert.equal(d.items[0].generatedAt, undefined);
  assert.match(d.upstream.attribution, /mentions, not verified advisories/);
});
