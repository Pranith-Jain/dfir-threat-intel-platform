#!/usr/bin/env node
/**
 * Drift guard for the hub navigation registry.
 *
 * src/data/threatintel-hubs.ts is the source of truth for hub tiles, sidebar
 * and catalog, but App.tsx registers routes by hand and pages-index.ts powers
 * Cmd+K. When a hub page is added to only one of the three, users get a tile
 * that 404s or a Cmd+K result with no route. This check is deliberately
 * string-level and dependency-free so it can run in CI before the build.
 *
 * Run: node scripts/check-nav-drift.mjs
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const APP = join(ROOT, 'src', 'App.tsx');
const PAGES = join(ROOT, 'src', 'data', 'pages-index.ts');
const HUBS = join(ROOT, 'src', 'data', 'threatintel-hubs.ts');

const pathsIn = (src) => new Set([...src.matchAll(/path:\s*'([^']+)'/g)].map((m) => m[1].split('?')[0]));
const normalize = (p) => p.split('?')[0];

/** Pure — returns the two drift lists. Empty arrays mean everything lines up. */
export function findNavDrift(appSrc, pagesSrc, hubsSrc) {
  const appPaths = pathsIn(appSrc);
  const indexPaths = pathsIn(pagesSrc);
  const hubPaths = [...pathsIn(hubsSrc)].filter((p) => p.startsWith('/threatintel/'));
  return {
    missingApp: hubPaths.filter((p) => !appPaths.has(normalize(p))).sort(),
    missingIndex: hubPaths.filter((p) => !indexPaths.has(normalize(p))).sort(),
  };
}

function main() {
  const drift = findNavDrift(
    readFileSync(APP, 'utf8'),
    readFileSync(PAGES, 'utf8'),
    readFileSync(HUBS, 'utf8')
  );
  const total = drift.missingApp.length + drift.missingIndex.length;
  if (total === 0) {
    console.log('  ✓ hub registry, App routes and pages-index are in sync');
    return;
  }
  if (drift.missingApp.length) console.error(`  ✗ hub pages with no App route:\n${drift.missingApp.map((p) => `      ${p}`).join('\n')}`);
  if (drift.missingIndex.length) console.error(`  ✗ hub pages missing from pages-index (Cmd+K):\n${drift.missingIndex.map((p) => `      ${p}`).join('\n')}`);
  process.exitCode = 1;
}

const invoked = process.argv[1] && import.meta.url.endsWith(process.argv[1].split('/').pop());
if (invoked) main();
