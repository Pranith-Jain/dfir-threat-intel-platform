#!/usr/bin/env node
/** Offline tests for the hub nav drift guard. No repo I/O.
 * Run: node --test scripts/check-nav-drift.test.mjs
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { findNavDrift, findHubPrerenderDrift } from './check-nav-drift.mjs';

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

test('findHubPrerenderDrift flags hub routes missing from prerender and the Worker map', () => {
  const app = `${APP}
  { path: '/dfir/ioc-triage/hub', Component: DfirCategoryHub },
  { path: '/threatintel/feeds/hub', Component: FeedHub },
  { path: '/threatintel/feeds/catalog', Component: Catalog },`;
  const prerender = `const ROUTES = [\n  '/threatintel/feeds/hub',\n];`;
  const map = `export const ROUTES = new Map([\n  ['/threatintel/feeds/hub', '/__prerendered/threatintel__feeds__hub'],\n]);`;
  assert.deepEqual(findHubPrerenderDrift(app, prerender, map), {
    missingPrerender: ['/dfir/ioc-triage/hub'],
    missingWorkerMap: ['/dfir/ioc-triage/hub'],
  });
});

test('findHubPrerenderDrift passes when every hub landing is prerendered and mapped', () => {
  const app = `const ROUTES = [
  { path: '/dfir/ioc-triage/hub', Component: DfirCategoryHub },
  { path: '/threatintel/feeds/hub', Component: FeedHub },
];`;
  const prerender = `const ROUTES = [\n  '/dfir/ioc-triage/hub',\n  '/threatintel/feeds/hub',\n];`;
  const map = `export const ROUTES = new Map([
  ['/dfir/ioc-triage/hub', '/__prerendered/dfir__ioc-triage__hub'],
  ['/threatintel/feeds/hub', '/__prerendered/threatintel__feeds__hub'],
]);`;
  assert.deepEqual(findHubPrerenderDrift(app, prerender, map), {
    missingPrerender: [],
    missingWorkerMap: [],
  });
});
