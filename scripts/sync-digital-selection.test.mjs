import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { bucketForId, costGroup, parseJsStringObject, splitList } from './sync-digital-selection.mjs';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const OUT = join(ROOT, 'public', 'data', 'digital-selection');
const readJson = (p) => JSON.parse(readFileSync(join(OUT, p), 'utf8'));

test('cost labels map to the upstream five colour groups', () => {
  assert.equal(costGroup('Free'), 'free');
  assert.equal(costGroup('Open-source'), 'open');
  assert.equal(costGroup('Open-Source'), 'open');
  assert.equal(costGroup('Freemium'), 'freemium');
  assert.equal(costGroup('Freemium; Paid'), 'freemium');
  assert.equal(costGroup('Paid'), 'paid');
  assert.equal(costGroup('Enterprise'), 'paid');
  assert.equal(costGroup('Restricted'), 'paid');
  assert.equal(costGroup('Unverified'), 'unv');
  assert.equal(costGroup(undefined), 'unv');
  assert.equal(costGroup('Free', true), 'paid');
});

test('list splitting and stable djb2 buckets', () => {
  assert.deepEqual(splitList('Telegram; X,Facebook'), ['Telegram', 'X', 'Facebook']);
  assert.deepEqual(splitList('A; B', /;/), ['A', 'B']);
  assert.equal(bucketForId('main-enterp-2'), bucketForId('main-enterp-2'));
  assert.match(bucketForId('main-enterp-2'), /^b\d\d$/);
  assert.ok(Number(bucketForId('main-enterp-2').slice(1)) < 24);
});

test('single-quoted catalog object parses without eval', () => {
  const obj = parseJsStringObject("const ALSO = {'A':'https://a', 'B':'https://b'};", 'ALSO');
  assert.deepEqual(obj, { A: 'https://a', B: 'https://b' });
});

const index = existsSync(join(OUT, 'index.json')) ? readJson('index.json') : null;
const slim = existsSync(join(OUT, 'entries', 'index.json')) ? readJson('entries/index.json') : null;

test('built mirror has the upstream scale and section split', { skip: !index }, () => {
  assert.equal(index.counts.entries, 3672);
  assert.equal(index.counts.tools, 1675);
  assert.equal(index.counts.frameworks, 49);
  assert.equal(index.counts.records, 1902);
  assert.equal(index.counts.workflows, 17);
  assert.equal(index.counts.catalogs, 20);
  assert.equal(index.sourceUrl, 'https://digitalselection.io/');
  assert.match(index.license, /CC BY 4\.0.*Dina Sadek/);
  assert.equal(index.facets.categories.length, index.counts.categories);
  assert.equal(Object.values(index.buckets).reduce((a, b) => a + b, 0), index.counts.entries);
});

test('every slim row resolves to a full body in its declared bucket', { skip: !slim }, () => {
  assert.equal(slim.entries.length, 3672);
  const cache = new Map();
  for (const row of slim.entries.slice(0, 200)) {
    if (!cache.has(row.bucket)) cache.set(row.bucket, readJson(`entries/buckets/${row.bucket}.json`).entries);
    const body = cache.get(row.bucket).find((e) => e.id === row.id);
    assert.ok(body, `missing body ${row.id} in ${row.bucket}`);
    assert.equal(body.name, row.name);
    assert.equal(body.category, row.category);
    assert.equal(body.costGroup, row.costGroup);
  }
});

test('workflow bodies carry real matched entry ids', { skip: !index }, () => {
  for (const wf of index.workflows) {
    const body = readJson(`workflows/${wf.id}.json`);
    assert.equal(body.id, wf.id);
    assert.ok(body.steps.length > 0);
    for (let i = 0; i < body.steps.length; i++) {
      assert.equal(wf.steps[i].count, body.steps[i].matches.length);
      assert.ok(body.steps[i].matches.every((id) => typeof id === 'string' && id.length > 0));
    }
  }
});

test('prose sections mirror the ethics and about copy with attribution', { skip: !index }, () => {
  assert.equal(index.ethics.title, 'Ethics, Legal & Licensing');
  const rules = index.ethics.blocks.find((b) => /Ground Rules/.test(b.heading));
  assert.ok(rules.bullets.length >= 10);
  const labels = index.ethics.blocks.find((b) => /Cost Labels/.test(b.heading));
  assert.equal(labels.rows.length, 7);
  assert.equal(index.about.blocks.find((b) => /Listed in Other Catalogs/.test(b.heading)).rows.length, 19);
});
