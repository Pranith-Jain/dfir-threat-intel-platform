/** Unit tests for scripts/submit-indexnow.mjs pure helpers. No network. */
import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { extractSitemapUrls, findIndexNowKey, buildIndexNowPayload, chunk } from './submit-indexnow.mjs';

test('extractSitemapUrls pulls + de-duplicates <loc> URLs, trimming whitespace', () => {
  const xml = `<?xml version="1.0"?>
  <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
    <url><loc>https://pranithjain.qzz.io/</loc></url>
    <url><loc>
      https://pranithjain.qzz.io/about </loc></url>
    <url><loc>https://pranithjain.qzz.io/about</loc></url>
    <url><loc>https://pranithjain.qzz.io/dfir</loc></url>
  </urlset>`;
  assert.deepEqual(extractSitemapUrls(xml), [
    'https://pranithjain.qzz.io/',
    'https://pranithjain.qzz.io/about',
    'https://pranithjain.qzz.io/dfir',
  ]);
  assert.deepEqual(extractSitemapUrls(''), []);
  assert.deepEqual(extractSitemapUrls('<urlset></urlset>'), []);
});

test('findIndexNowKey prefers INDEXNOW_KEY, then scans public/<key>.txt matching its stem', () => {
  const dir = mkdtempSync(join(tmpdir(), 'idxnow-'));
  // no key
  assert.equal(findIndexNowKey(dir, {}), '');
  // env key
  assert.equal(findIndexNowKey(dir, { INDEXNOW_KEY: 'abcd1234efgh' }), 'abcd1234efgh');
  // invalid env key falls through to scan
  const key = 'a'.repeat(64);
  writeFileSync(join(dir, `${key}.txt`), key);
  assert.equal(findIndexNowKey(dir, { INDEXNOW_KEY: 'bad key!' }), key);
  assert.equal(findIndexNowKey(dir, {}), key);
  // file whose content doesn't match stem doesn't count
  writeFileSync(join(dir, 'bbbbbbbbbbbb.txt'), 'not-the-stem');
  assert.notEqual(findIndexNowKey(dir, {}), 'bbbbbbbbbbbb');
});

test('buildIndexNowPayload shapes the IndexNow request body', () => {
  assert.deepEqual(
    buildIndexNowPayload({
      host: 'pranithjain.qzz.io',
      key: 'k'.repeat(32),
      keyLocation: `https://pranithjain.qzz.io/${'k'.repeat(32)}.txt`,
      urlList: ['https://pranithjain.qzz.io/'],
    }),
    {
      host: 'pranithjain.qzz.io',
      key: 'k'.repeat(32),
      keyLocation: `https://pranithjain.qzz.io/${'k'.repeat(32)}.txt`,
      urlList: ['https://pranithjain.qzz.io/'],
    }
  );
});

test('chunk splits lists into IndexNow batches', () => {
  assert.deepEqual(chunk([1, 2, 3, 4, 5], 2), [[1, 2], [3, 4], [5]]);
  assert.deepEqual(chunk([], 10), []);
  const big = Array.from({ length: 20_001 }, (_, i) => i);
  assert.equal(chunk(big, 10_000).length, 3);
});
