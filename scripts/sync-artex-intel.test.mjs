#!/usr/bin/env node
/**
 * Offline tests for the intel-sauron-ai/artex_intel mirror builder.
 *
 * Pins the RFC-4180 CSV parser (quoted commas + embedded newlines) and the
 * derived index stats. No network calls.
 *
 * Run: node --test scripts/sync-artex-intel.test.mjs
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { buildDataset, mapIocRow, mapSourceRow, parseCsv } from './sync-artex-intel.mjs';

const IOCS_CSV = `indicator,type,priority,context,attack,source_id,source_url,reported,review_by,snapshot
bloonspace.com,domain,P1,"FOG0003 ZQAgent C2",T1095,S6 SIG,https://example.com/s6,2026-10-29,,2026-12-20
"106.55.34.199",ipv4,P3,"Infrastructure inventory only, may be reassigned",T1595 T1071,"TAL RL",https://example.com/tal,,,2026-12-20
"multi
line",user_agent,P2,"Quoted ""inner"" value",,SIG,https://example.com/sig,,2026-12-30,2026-12-20
`;

const SOURCES_CSV = `id,description,url,lookup_values,context_values
SIG,CISA Sigma,https://example.com/sig,2,1
TAL,"Talos | historical addresses",https://example.com/tal,1,0
`;

test('parseCsv handles quoted commas, escaped quotes and embedded newlines', () => {
  const rows = parseCsv('a,b\n"x, y","he said ""hi"""\n"line1\nline2",z\n');
  assert.deepEqual(rows, [
    ['a', 'b'],
    ['x, y', 'he said "hi"'],
    ['line1\nline2', 'z'],
  ]);
});

test('mapIocRow splits attack and source tokens while keeping the raw source id', () => {
  const [raw] = parseCsv(IOCS_CSV).slice(1);
  const header = parseCsv(IOCS_CSV)[0];
  const obj = Object.fromEntries(header.map((h, i) => [h, raw[i]]));
  const row = mapIocRow(obj);
  assert.equal(row.indicator, 'bloonspace.com');
  assert.deepEqual(row.attack, ['T1095']);
  assert.deepEqual(row.sourceIds, ['S6', 'SIG']);
  assert.equal(row.sourceId, 'S6 SIG');
});

test('mapSourceRow parses the source register counts', () => {
  const [header, raw] = parseCsv(SOURCES_CSV);
  const obj = Object.fromEntries(header.map((h, i) => [h, raw[i]]));
  const row = mapSourceRow(obj);
  assert.equal(row.id, 'SIG');
  assert.equal(row.lookupValues, 2);
  assert.equal(row.contextValues, 1);
});

test('buildDataset derives counts, technique coverage and optional files', () => {
  const { index, iocs } = buildDataset({
    iocsCsv: IOCS_CSV,
    sourcesCsv: SOURCES_CSV,
    reportsJson: JSON.stringify({ SIG: 'https://example.com/report' }),
    coverageJson: JSON.stringify({ unique: 3, priorities: { P1: 1, P2: 1, P3: 1 } }),
  });
  assert.equal(iocs.length, 3);
  assert.equal(iocs[2].indicator, 'multi\nline');
  assert.equal(iocs[2].context, 'Quoted "inner" value');
  assert.deepEqual(iocs[1].attack, ['T1595', 'T1071']);
  assert.deepEqual(iocs[1].sourceIds, ['TAL', 'RL']);
  assert.equal(index.stats.total, 3);
  assert.deepEqual(index.stats.byType, { domain: 1, ipv4: 1, user_agent: 1 });
  assert.deepEqual(index.stats.byPriority, { P1: 1, P2: 1, P3: 1 });
  assert.deepEqual(index.stats.attackTechniques, ['T1071', 'T1095', 'T1595']);
  assert.equal(index.stats.withAttack, 2);
  assert.equal(index.stats.withReported, 1);
  assert.equal(index.stats.withReviewBy, 1);
  assert.equal(index.stats.latestSnapshot, '2026-12-20');
  assert.equal(index.stats.sourceCount, 2);
  assert.equal(index.reports.SIG, 'https://example.com/report');
  assert.equal(index.coverage.unique, 3);
  assert.equal(index.sources.length, 2);
  assert.match(index.upstream.caveat, /lead for investigation/);
});

test('buildDataset tolerates malformed optional JSON', () => {
  const { index } = buildDataset({
    iocsCsv: IOCS_CSV,
    sourcesCsv: SOURCES_CSV,
    reportsJson: 'not json',
    coverageJson: '[]',
  });
  assert.equal(index.reports, null);
  assert.equal(index.coverage, null);
});
