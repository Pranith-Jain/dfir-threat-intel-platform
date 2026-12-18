#!/usr/bin/env node
/** Offline test for the mirrored-feed registry. No network calls.
 * Run: node --test scripts/feed-registry.test.mjs
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { FEEDS, feedMeta, validateFeedRegistry } from './lib/feed-registry.mjs';

test('registry is valid and every feed has a mirror + destination', () => {
  assert.deepEqual(validateFeedRegistry(), []);
  assert.deepEqual(Object.keys(FEEDS), ['cantina', 'ticsg', 'secureflow']);
  for (const feed of Object.values(FEEDS)) {
    assert.match(feed.site, /^https:\/\//);
    assert.match(feed.tabPath, /^\/threatintel\/cves\//);
    assert.equal(feed.sourceKind, 'raw');
  }
});

test('feedMeta rejects unknown ids', () => {
  assert.throws(() => feedMeta('nope'), /unknown mirrored feed/);
});

test('validation catches missing fields, duplicate destinations and bad caps', () => {
  const bad = {
    a: { label: 'A', site: 'https://a.test', dataDir: 'same', tabPath: '/a', maxItems: 100, sourceKind: 'raw' },
    b: { label: 'B', site: 'https://b.test', dataDir: 'same', tabPath: '/a', maxItems: 0, sourceKind: 'nope' },
  };
  const errors = validateFeedRegistry(bad);
  assert.ok(errors.some((e) => e.includes('duplicate dataDir')));
  assert.ok(errors.some((e) => e.includes('duplicate tabPath')));
  assert.ok(errors.some((e) => e.includes('maxItems')));
  assert.ok(errors.some((e) => e.includes('sourceKind')));
});
