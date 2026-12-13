#!/usr/bin/env node
/**
 * Offline tests for the nday.land discussed mirror. The row markup is the
 * fragile part (upstream redesigns often), so the parsers are pinned here with
 * a small inline fixture — no network calls.
 *
 * Run: node --test scripts/sync-nday-land.test.mjs
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { buildDataset, parseDiscussed } from './sync-nday-land.mjs';

const FIXTURE = `
<html><head><title>Researchers are discussing · nday</title></head><body>
<ul>
  <li class="dzr" data-row="" data-id="CVE-2026-142748" data-href="/vuln/CVE-2026-142748">
    <span class="cur"></span><span class="dz-rk">1</span>
    <div class="dz-heat"><span class="dz-n">56</span><span class="dz-u">researchers</span>
      <span class="sr">56 researchers mentioned this in the last 7 days</span><svg class="dz-bar"></svg></div>
    <div class="dz-m"><div class="dz-l1"><a class="dz-a" href="/vuln/CVE-2026-142748"><span class="dz-id">CVE-2026-142748</span>
      <span class="dz-t">.NET Framework Remote Code Execution Vulnerability</span></a></div>
      <div class="dz-l2"><span class="dz-st st-kev" title="added to KEV">KEV</span>
        <span class="dz-fc"><span class="dz-more">&#43;52</span></span></div></div>
    <svg class="dz-sp dz-up" aria-label="7-day trend: rising"></svg>
  </li>
  <li class="dzr" data-row="" data-id="CVE-2026-142749" data-href="/vuln/CVE-2026-142749">
    <span class="cur"></span><span class="dz-rk">2</span>
    <div class="dz-heat"><span class="dz-n">8</span><span class="dz-u">researchers</span><svg class="dz-bar"></svg></div>
    <div class="dz-m"><div class="dz-l1"><a class="dz-a" href="/vuln/CVE-2026-142749"><span class="dz-id">CVE-2026-142749</span>
      <span class="dz-t">Example &amp; Co RCE</span></a></div>
      <div class="dz-l2"><span class="dz-st st-poc" title="public PoC">PoC</span></div></div>
    <svg class="dz-sp dz-down" aria-label="7-day trend: falling"></svg>
  </li>
</ul></body></html>
`;

test('parseDiscussed reads rank, count, status tags and trend from each row', () => {
  const rows = parseDiscussed(FIXTURE);
  assert.equal(rows.length, 2);
  assert.deepEqual(rows[0], {
    id: 'CVE-2026-142748',
    rank: 1,
    title: '.NET Framework Remote Code Execution Vulnerability',
    researchers: 56,
    statuses: ['kev'],
    trend: 'rising',
    url: 'https://www.nday.land/vuln/CVE-2026-142748',
  });
  assert.deepEqual(rows[1].statuses, ['poc']);
  assert.equal(rows[1].trend, 'falling');
  assert.equal(rows[1].researchers, 8);
  assert.equal(rows[1].title, 'Example & Co RCE');
});

test('buildDataset pins provenance and never calls it exploitation evidence', () => {
  const d = buildDataset(parseDiscussed(FIXTURE), '2026-12-13T00:00:00Z');
  assert.equal(d.generatedAt, '2026-12-13T00:00:00Z');
  assert.equal(d.window, '7d');
  assert.equal(d.count, 2);
  assert.equal(d.upstream.site, 'https://www.nday.land');
  assert.equal(d.upstream.url, 'https://www.nday.land/discussed');
  assert.match(d.upstream.attribution, /not lifecycle, KEV or exploitation evidence/i);
});

test('parseDiscussed drops malformed CVE ids', () => {
  const html = FIXTURE.replace(/CVE-2026-142749/g, 'CVE-26-142749');
  const rows = parseDiscussed(html);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].id, 'CVE-2026-142748');
});

test('parseDiscussed dedupes a repeated CVE id', () => {
  const dup = FIXTURE.replace(/CVE-2026-142749/g, 'CVE-2026-142748');
  const rows = parseDiscussed(dup);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].researchers, 56);
});

test('parseDiscussed caps the board at 50 rows', () => {
  const many = Array.from({ length: 60 }, (_, i) => {
    const id = `CVE-2026-${String(100000 + i)}`;
    return `<li class="dzr" data-id="${id}"><span class="dz-rk">${i + 1}</span>` +
      `<div class="dz-heat"><span class="dz-n">${i}</span></div>` +
      `<div class="dz-m"><span class="dz-t">Title ${i}</span></div></li>`;
  }).join('\n');
  const rows = parseDiscussed(many);
  assert.equal(rows.length, 50);
  assert.equal(rows[49].id, 'CVE-2026-100049');
});

test('parseDiscussed clips long titles and defaults a missing trend to steady', () => {
  const longTitle = 'A'.repeat(400);
  const html = `<li class="dzr" data-id="CVE-2026-999999"><span class="dz-rk">1</span>` +
    `<div class="dz-heat"><span class="dz-n">3</span></div>` +
    `<div class="dz-m"><span class="dz-t">${longTitle}</span></div></li>`;
  const rows = parseDiscussed(html);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].title.length, 240);
  assert.equal(rows[0].trend, 'steady');
  assert.deepEqual(rows[0].statuses, []);
});

test('parseDiscussed returns [] for non-string input', () => {
  assert.deepEqual(parseDiscussed(undefined), []);
});
