/** Offline parser tests for the bounded DarkNyx API snapshot. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  groupCounts,
  rows,
  safeText,
  slimChannels,
  slimHistory,
  slimOnions,
  slimPosts,
  slimStats,
  slimTrends,
  slimVictims,
} from './sync-darknyx.mjs';

test('safeText collapses whitespace, truncates and rejects non-strings', () => {
  assert.equal(safeText('  hello   world\n'), 'hello world');
  assert.equal(safeText('abcdef', 3), 'abc…');
  assert.equal(safeText(42), null);
  assert.equal(safeText(''), null);
});

test('rows ignores error envelopes and missing arrays', () => {
  assert.deepEqual(rows({ victims: [1, 2] }, 'victims'), [1, 2]);
  assert.deepEqual(rows({ error: 'nope' }, 'victims'), []);
  assert.deepEqual(rows(null, 'victims'), []);
});

test('slimStats ranks category/rating/discovery counts', () => {
  const s = slimStats({
    domain_count: 67542,
    page_count: 174441,
    category_counts: { other: 33036, ransomware: 11972 },
    rating_counts: { unrated: 24298, dangerous: 9092 },
    discovery_counts: { dead: 57756, verified: 43835 },
  });
  assert.equal(s.domainCount, 67542);
  assert.deepEqual(s.categories.map((c) => c.key), ['other', 'ransomware']);
  assert.deepEqual(s.discovery.map((c) => c.key), ['dead', 'verified']);
});

test('slimVictims and groupCounts bound and group the sample', () => {
  const payload = {
    total: 4899,
    victims: [
      { id: 1, group_name: 'lockbit5', victim_name: 'Acme Corp', discovered_at: '2026-11-30T00:00:00Z', description: 'A '.repeat(400), link: 'https://www.ransomlook.io/group/lockbit5', has_screenshot: true },
      { id: 2, group_name: 'lockbit5', victim_name: 'Beta Ltd', link: 'javascript:alert(1)' },
      { id: 3, group_name: 'qilin', victim_name: 'Gamma' },
    ],
  };
  const v = slimVictims(payload, 2);
  assert.equal(v.length, 2);
  assert.equal(v[0].description.endsWith('…'), true);
  assert.equal(v[1].link, null);
  assert.deepEqual(groupCounts(v), [{ group: 'lockbit5', count: 2 }]);
});

test('slimChannels and slimPosts keep only attributed, bounded fields', () => {
  const channels = slimChannels({ channels: [{ channel: 'thehackernews', posts_in_window: 47, visible_posts: 47, last_post_at: '2026-11-30T05:47:57Z' }] });
  assert.equal(channels[0].postsInWindow, 47);
  const posts = slimPosts({ posts: [{ channel: 'thehackernews', posted_at: '2026-11-30T05:47:57Z', url: 'https://t.me/thehackernews/10776', snippet: 'CVE-2026-1234', indicators: ['cve', 7], hashtags: [] }] }, 5);
  assert.equal(posts[0].indicators.length, 1);
  assert.equal(posts[0].snippet, 'CVE-2026-1234');
});

test('slimTrends sorts by mention count and slimHistory trims points', () => {
  const trends = slimTrends({ trends: [
    { domain: 'a.onion', currency: 'USD', count: 2, avg_price: 3 },
    { domain: 'b.onion', currency: 'USD', count: 40, avg_price: 100, min_price: 1, max_price: 500 },
  ] }, 1);
  assert.equal(trends[0].domain, 'b.onion');
  const history = slimHistory({ series: [{ category: 'Illicit marketplaces', currency: 'BTC', points: Array.from({ length: 30 }, (_, i) => ({ day: `d${i}`, pages: i, domains: i, median: i })) }] }, 3);
  assert.equal(history[0].points.length, 3);
  assert.equal(history[0].points[0].day, 'd27');
});

test('slimOnions samples rows, ranks facets and never stores a link', () => {
  const payload = {
    total: 24053,
    facets: { type: { adult: 4742, ransomware: 202 }, label: { Unrated: 9489 } },
    results: [
      { host: 'abc.onion', title: 'Forum', type: 'forum', label: 'Dangerous', severity: 'bad', is_up: true, page_count: 29 },
      { host: 'xyz.onion', title: 'Explicit', type: 'adult', label: 'Unrated', is_up: true },
      { host: 'def.onion', title: 'Mirror', type: 'legitimate-mirror', label: 'Verified', is_up: false },
    ],
  };
  const out = slimOnions(payload, 2);
  assert.equal(out.total, 24053);
  assert.equal(out.results.length, 2);
  assert.equal(out.results.some((r) => r.host === 'xyz.onion'), false);
  assert.equal(out.results[0].host, 'abc.onion');
  assert.equal('url' in out.results[0], false);
  assert.deepEqual(out.facets.type.map((f) => f.key), ['adult', 'ransomware']);
});
