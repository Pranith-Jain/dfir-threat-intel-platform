import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  parseBreachLedger,
  parseBreachGroups,
  parseBreachCountries,
  parseBreachSectors,
} from './build-breachhouse-manifest.mjs';

const ledgerHtml = `
<table class="ls-ledger"><tbody id="postsBody">
<tr class="data-row" data-country="ZA" data-group="Scarlettgroup" data-leak="pending" data-target="sasol.com">
  <td class="av-n">01</td>
  <th scope="row"><a href="/ransomware-victim/scarlettgroup-sasolcom-abc"><strong class="target">sasol.com</strong></a></th>
  <td><a href="/groups/scarlettgroup" class="group-link">Scarlettgroup</a></td>
  <td><a href="/country/ZA">ZA</a></td>
  <td><a href="/category/energy" title="See all Energy victims">Energy</a></td>
  <td><time datetime="2026-12-13" title="Indexed">13 Dec</time></td>
</tr>
<tr id="details-1" class="details-row" hidden><td><p>Telegram link: professional/enterprise only</p></td></tr>
<tr class="data-row" data-country="" data-group="boxed.pw" data-leak="leaked" data-target="logs.zip">
  <th scope="row"><a href="/stealer/boxedpw-logszip-def"><strong class="target">logs.zip</strong></a></th>
  <td><time datetime="2026-12-12"></time></td>
</tr>
</tbody></table>`;

test('parseBreachLedger reads visible row metadata only', () => {
  const rows = parseBreachLedger(ledgerHtml, 'ransomware-victim');
  assert.equal(rows.length, 1, 'hidden details-row and wrong-prefix row are ignored');
  assert.equal(rows[0].target, 'sasol.com');
  assert.equal(rows[0].group, 'Scarlettgroup');
  assert.equal(rows[0].country, 'ZA');
  assert.equal(rows[0].sector, 'Energy');
  assert.equal(rows[0].leakStatus, 'pending');
  assert.equal(rows[0].discovered, '2026-12-13');
  assert.match(rows[0].url, /^https:\/\/breach\.house\/ransomware-victim\//);
});

test('parseBreachGroups reads group cards with dedupe', () => {
  const html = `<div class="group-card" data-name="pear" data-count="159" data-recent="2026-12-13"></div>
                <div class="group-card" data-name="pear" data-count="159" data-recent="2026-12-13"></div>`;
  const rows = parseBreachGroups(html);
  assert.equal(rows.length, 1);
  assert.deepEqual(rows[0], { slug: 'pear', name: 'pear', targets: 159, recent: '2026-12-13', url: 'https://breach.house/groups/pear' });
});

test('parseBreachCountries reads per-type counts', () => {
  const html = `<li class="ct-card" data-v="United States US" data-i="0" data-r="12874" data-b="533" data-l="12" data-t="13419">
    <a class="ct-card-a" data-country="US" href="/country/US">United States</a></li>`;
  const rows = parseBreachCountries(html);
  assert.equal(rows.length, 1);
  assert.deepEqual(rows[0], { code: 'US', name: 'United States', ransomware: 12874, breaches: 533, leads: 12, total: 13419, url: 'https://breach.house/country/US' });
});

test('parseBreachSectors reads sector cards', () => {
  const html = `<div class="sector-card"><a class="sector-card__head" href="/category/communication-marketing">
    <span class="sector-card__name">Communication / Marketing</span><span class="sector-card__n">5028</span></a></div>`;
  const rows = parseBreachSectors(html);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].name, 'Communication / Marketing');
  assert.equal(rows[0].victims, 5028);
});
