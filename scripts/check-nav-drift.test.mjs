#!/usr/bin/env node
/** Offline tests for the hub nav drift guard. No repo I/O.
 * Run: node --test scripts/check-nav-drift.test.mjs
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { findNavDrift } from './check-nav-drift.mjs';

const APP = `const ROUTES = [
  { path: '/threatintel/cves/cves', Component: CveIntel },
  { path: '/threatintel/cves/cantina', Component: Cantina },
  { path: '/threatintel/cves/tic-sg', Component: Ticsg },
  { path: '/dfir/cve', Component: CveLookup },
];`;
const HUBS = `pages: [
  { path: '/threatintel/cves/cves', tabId: 'cves', label: 'CVE Intel', compVar: 'CveIntel' },
  { path: '/threatintel/cves/cantina?tab=cantina', tabId: 'cantina', label: 'Cantina', compVar: 'Cantina' },
  { path: '/threatintel/cves/tic-sg', tabId: 'ticsg', label: 'tic.sg', compVar: 'Ticsg' },
]`;
const PAGES = `export const PAGES = [
  { path: '/threatintel/cves/cves', label: 'CVE Intel', group: 'threatintel' },
  { path: '/threatintel/cves/cantina', label: 'Cantina', group: 'threatintel' },
  { path: '/threatintel/cves/tic-sg', label: 'tic.sg', group: 'threatintel' },
];`;

test('findNavDrift passes when every hub page has a route and index entry', () => {
  assert.deepEqual(findNavDrift(APP, PAGES, HUBS), { missingApp: [], missingIndex: [] });
});

test('findNavDrift reports missing App routes and Cmd+K entries separately', () => {
  const appWithoutTicsg = APP.replace(`  { path: '/threatintel/cves/tic-sg', Component: Ticsg },\n`, '');
  const pagesWithoutTicsg = PAGES.replace(`  { path: '/threatintel/cves/tic-sg', label: 'tic.sg', group: 'threatintel' },\n`, '');
  const d = findNavDrift(appWithoutTicsg, pagesWithoutTicsg, HUBS);
  assert.deepEqual(d.missingApp, ['/threatintel/cves/tic-sg']);
  assert.deepEqual(d.missingIndex, ['/threatintel/cves/tic-sg']);
});

test('findNavDrift ignores non-hub paths and query suffixes', () => {
  const d = findNavDrift(APP, PAGES, HUBS);
  assert.ok(!d.missingApp.some((p) => p.startsWith('/dfir/')));
  assert.ok(!d.missingApp.some((p) => p.includes('?')));
});
