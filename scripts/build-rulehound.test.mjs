import test from 'node:test';
import assert from 'node:assert/strict';
import { parseCsvLine, parseCsv, mapRule, mergeRule, buildIndex } from './build-rulehound.mjs';

test('parseCsvLine honours quoted commas and doubled quotes', () => {
  assert.deepEqual(parseCsvLine('a,"b,c","he said ""hi""",d'), ['a', 'b,c', 'he said "hi"', 'd']);
});

test('parseCsv strips BOM and maps headers to fields', () => {
  const rows = parseCsv('\uFEFFRule ID,Title,Technique IDs\n"abc-1","A rule, quoted","T1055, T1078"\n');
  assert.equal(rows.length, 1);
  assert.equal(rows[0]['Rule ID'], 'abc-1');
  assert.equal(rows[0]['Title'], 'A rule, quoted');
  assert.equal(rows[0]['Technique IDs'], 'T1055, T1078');
});

test('mapRule splits techniques and keeps the tactic', () => {
  const rule = mapRule(
    {
      'Rule ID': 'r-1',
      Title: 'Suspicious login',
      Source: 'Sigma Rules',
      'Technique IDs': 'T1078, T1110',
      'Technique Names': 'Valid Accounts, Brute Force',
      Severity: 'High',
      'Platform / Log Source': 'windows / security',
      Created: '2024-01-01',
      'Source URL': 'https://example.test/rule.yml',
      'Ingested At': '2026-11-29 01:16:46 UTC',
    },
    'Initial Access',
    'TA0001'
  );
  assert.equal(rule.id, 'r-1');
  assert.deepEqual(rule.techniqueIds, ['T1078', 'T1110']);
  assert.deepEqual(rule.tactics, [{ tactic: 'Initial Access', tacticId: 'TA0001' }]);
});

test('mergeRule unions tactics and techniques for the same Rule ID', () => {
  const a = mapRule({ 'Rule ID': 'r-1', Title: 'x', 'Technique IDs': 'T1', 'Technique Names': 'One' }, 'Execution', 'TA0002');
  const b = mapRule({ 'Rule ID': 'r-1', Title: 'x', 'Technique IDs': 'T1,T2', 'Technique Names': 'One,Two' }, 'Stealth', 'TA0005');
  mergeRule(a, b);
  assert.deepEqual(a.techniqueIds, ['T1', 'T2']);
  assert.deepEqual(a.techniqueNames, ['One', 'Two']);
  assert.equal(a.tactics.length, 2);
});

test('buildIndex de-duplicates rows and reports summary totals', async () => {
  const csvs = {
    '0': [
      'Last Checked / Synced (UTC),2026-11-30 05:45:22 UTC,Total Unique Rules,10002',
      'MITRE ATT&CK Tactic,Tactic ID,Rule Entries in Tab,Tab Name',
      'Initial Access,TA0001,2,Initial Access',
      'Execution,TA0002,1,Execution',
    ].join('\n'),
    '9831728': [
      'Rule ID,Title,Source,Technique IDs,Technique Names,Severity,Platform / Log Source,Created,Source URL,Ingested At',
      'r-1,Rule one,Sigma Rules,T1055,Process Injection,High,windows,2024-01-01,https://example.test/1,2026-11-29 01:16:46 UTC',
      'r-2,Rule two,Elastic Detection Rules,T1078,Valid Accounts,Low,linux,2024-02-01,https://example.test/2,2026-11-29 01:16:46 UTC',
    ].join('\n'),
    '810426169': [
      'Rule ID,Title,Source,Technique IDs,Technique Names,Severity,Platform / Log Source,Created,Source URL,Ingested At',
      'r-1,Rule one,Sigma Rules,T1106,Native API,High,windows,2024-01-01,https://example.test/1,2026-11-29 01:16:46 UTC',
    ].join('\n'),
  };
  // The real build has a ≥10k floor; exercise the merge/filter logic with a
  // larger synthetic set instead of weakening the production guard.
  const many = [];
  for (let i = 0; i < 10_000; i++) {
    many.push(`r-${i + 10},Rule ${i},Sigma Rules,T${i},Technique ${i},Medium,windows,2024-01-01,https://example.test/${i},2026-11-29 01:16:46 UTC`);
  }
  csvs['9831728'] = csvs['9831728'].split('\n')[0] + '\n' + csvs['9831728'].split('\n').slice(1).join('\n') + '\n' + many.join('\n');

  const idx = await buildIndex(async (gid) => csvs[gid]);
  assert.equal(idx.counts.rules, 10_002);
  assert.equal(idx.counts.tabRows, 10_003);
  assert.equal(idx.counts.tabs, 2);
  const r1 = idx.rules.find((r) => r.id === 'r-1');
  assert.deepEqual(r1.techniqueIds, ['T1055', 'T1106']);
  assert.equal(r1.tactics.length, 2);
});
