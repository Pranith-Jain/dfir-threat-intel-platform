import test from 'node:test';
import assert from 'node:assert/strict';
import { buildWeaknesses, buildProofs, buildViews, buildIndex, countLean } from './build-vulnology-manifest.mjs';

const catalog = {
  version: '5.0',
  date: '2026-10-28',
  source: 'https://cwe.mitre.org/data/xml/cwec_v5.0.xml.zip',
  xml_sha256: 'abc',
  entries: [
    { id: 284, name: 'Improper Access Control', abstraction: 'Base', status: 'Stable', structure: 'Simple' },
    { id: 269, name: 'Improper Privilege Management', abstraction: 'Base', status: 'Stable', structure: 'Simple' },
    { id: 999, name: 'Bad', abstraction: 'Variant', status: 'Draft', structure: 'Simple' },
  ],
  groupings: [{ id: 1 }, { id: 2 }],
  views: [
    { id: 1000, name: 'Comprehensive CWE Dictionary', type: 'View', status: 'Stable', members: [284, 269] },
    { id: 1003, name: 'Software Weaknesses', type: 'View', status: 'Stable', members: [284] },
  ],
};

const inventory = {
  coverage: [
    {
      id: 284,
      definition: 'CWE.ImproperAccessControl',
      clauses: [
        { source: 'description', meaning: 'unauthorized actor/resource in approved scope', models: ['AccessControl.inScope'], theorems: ['T1', 'T2'] },
        { source: 'technical_nuance', meaning: 'implementation does not enforce restrictions', models: ['EnforcementFailure'], theorems: ['T2'], boundaries: ['B1'] },
      ],
    },
  ],
  parent_proofs: [
    { child: 269, parent: 284, views: [1000], transfers: ['T3'], boundaries: ['B2'] },
  ],
};

test('buildWeaknesses merges catalogue and formalisation, dedupes theorems', () => {
  const rows = buildWeaknesses(catalog, inventory);
  assert.equal(rows.length, 3);
  const row = rows.find((r) => r.id === 'CWE-284');
  assert.equal(row.formalized, true);
  assert.equal(row.clauseCount, 2);
  assert.equal(row.theoremCount, 2); // T1, T2 (T2 appears twice)
  assert.equal(row.boundaryCount, 1);
  assert.match(row.sourceUrl, /chainreactors\/vulnology/);
  assert.equal(rows.find((r) => r.id === 'CWE-999').formalized, false);
  assert.equal(rows[0].id, 'CWE-269'); // numeric sort
});

test('buildWeaknesses stores no upstream prose or Lean source', () => {
  const row = buildWeaknesses(catalog, inventory).find((r) => r.id === 'CWE-284');
  const json = JSON.stringify(row);
  assert.ok(!json.includes('unauthorized actor')); // the upstream meaning field is dropped
  assert.ok(!json.includes('sorry'));
  assert.ok(!json.includes('theorem '));
});

test('buildProofs and buildViews produce slim attributed rows', () => {
  const proofs = buildProofs(inventory);
  assert.equal(proofs.length, 1);
  assert.deepEqual(proofs[0], {
    child: 'CWE-269',
    parent: 'CWE-284',
    views: [1000],
    transfers: 1,
    boundaries: 1,
    transferNames: ['T3'],
    url: 'https://github.com/chainreactors/vulnology/blob/main/VulnologyTests/Proofs',
  });
  const views = buildViews(catalog);
  assert.equal(views.length, 2);
  assert.equal(views[0].members, 2);
});

test('buildIndex counts views and keeps licence/platform facts', () => {
  const { index } = buildIndex(catalog, inventory, { cweModules: 2 }, '2026-12-13T00:00:00.00Z');
  assert.equal(index.counts.formalized, 1);
  assert.equal(index.counts.parentProofs, 1);
  assert.equal(index.counts.view1000ListedMembers, 2);
  assert.equal(index.counts.view1003ListedMembers, 1);
  assert.match(index.upstream.licence, /PolyForm Noncommercial/);
  assert.equal(index.upstream.platform, 'https://cyber.chainreactors.cn/');
  assert.ok(index.notes.some((n) => n.includes('no Lean source')));
  assert.ok(!JSON.stringify(index).includes('unauthorized actor'));
});

test('countLean is safe for a missing directory', () => {
  assert.equal(countLean('/definitely/not/here', 'Vulnology/CWE'), 0);
});
