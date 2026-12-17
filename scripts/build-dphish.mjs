#!/usr/bin/env node
/**
 * Build the dPhish (dphish.com) phishing threat-intel manifest under
 * public/data/threat-intel/dphish/.
 *
 * Reads staging in ./threat-intel-staging/dphish/ (created by
 * `node scripts/sync-dphish.mjs`) and emits:
 *   index.json                     (slim — source meta, counts, slim entries)
 *   indicators/shard-NNN.json      (64 hash buckets, each a slug → body map)
 *
 * Bodies are SHARDED, not one-file-per-indicator: the dPhish TAXII collection
 * grew from ~300 to 10k+ indicators in a week, and 10k per-body files alone
 * blew the Workers Free 20,000 static-asset cap (deploy error 10304). The
 * shard function MUST stay in sync with `dphishShardForSlug` in
 * worker/lib/threat-intel-manifest.ts — both use djb2 over the lowercase
 * slug, mod DPHISH_SHARDS.
 *
 * The manifest is read at runtime by worker/lib/threat-intel-manifest.ts
 * through env.ASSETS — no D1, no KV, no public fetch.
 */
import { readFileSync, mkdirSync, existsSync, readdirSync, unlinkSync } from 'node:fs';
import { writeCompactJsonIfChanged } from './lib/write-if-changed.mjs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const ROOT = process.cwd();
const STAGING = join(ROOT, 'threat-intel-staging', 'dphish');
const OUT = join(ROOT, 'public', 'data', 'threat-intel', 'dphish');

export const DPHISH_SHARDS = 64;

/**
 * Deterministic shard name for an indicator slug. Kept identical to
 * `dphishShardForSlug` in worker/lib/threat-intel-manifest.ts — changing the
 * hash here without changing the loader makes every body unreadable.
 */
export function dphishShardForSlug(slug) {
  const s = String(slug).toLowerCase();
  let h = 5381;
  for (let i = 0; i < s.length; i++) h = ((h << 5) + h + s.charCodeAt(i)) >>> 0;
  return `shard-${(h % DPHISH_SHARDS).toString().padStart(3, '0')}`;
}

function hashString(s) {
  let h = 5381;
  for (let i = 0; i < s.length; i++) h = ((h << 5) + h + s.charCodeAt(i)) >>> 0;
  return h.toString(16).padStart(8, '0');
}

function safeFilename(slug) {
  return String(slug).replace(/\//g, '__').replace(/[^A-Za-z0-9._-]/g, '_');
}

/** Human-friendly, collision-safe slug for an indicator's observable value. */
function indicatorSlug(value, stixId) {
  const base = safeFilename(String(value ?? 'unknown')).slice(0, 100) || 'unknown';
  const suffix = hashString(`${value ?? ''}|${stixId ?? ''}`).slice(0, 6);
  return `${base}-${suffix}`;
}

function readStaging() {
  const p = join(STAGING, 'indicators.json');
  if (!existsSync(p)) {
    console.error(`  ⚠ no staging file at ${p} — run \`node scripts/sync-dphish.mjs\` first`);
    process.exit(1);
  }
  return JSON.parse(readFileSync(p, 'utf8'));
}

function toSlim(ind, slug) {
  return {
    slug,
    stixId: ind.stixId,
    value: ind.value,
    category: ind.category,
    mainObservableType: ind.mainObservableType,
    active: !ind.revoked,
    revoked: ind.revoked,
    confidence: ind.confidence,
    score: ind.score,
    created: ind.created,
    modified: ind.modified,
    validUntil: ind.validUntil,
    description: ind.description,
    sizeBytes: ind.sizeBytes ?? 0,
  };
}

function main() {
  console.log('dPhish build — writing into', OUT);
  const staged = readStaging();
  const indicators = Array.isArray(staged.indicators) ? staged.indicators : [];
  if (indicators.length === 0) {
    console.error('  ✘ staging has zero indicators — aborting');
    process.exit(1);
  }

  mkdirSync(join(OUT, 'indicators'), { recursive: true });

  const slim = [];
  const byCategory = {};
  const shards = new Map();
  let active = 0;
  for (const ind of indicators) {
    const slug = indicatorSlug(ind.value, ind.stixId);
    const body = { ...ind, slug, active: !ind.revoked, sizeBytes: Buffer.byteLength(JSON.stringify(ind), 'utf8') };
    const shard = dphishShardForSlug(slug);
    if (!shards.has(shard)) shards.set(shard, {});
    // Lowercase key: the loader always looks slugs up case-insensitively.
    shards.get(shard)[slug.toLowerCase()] = body;
    slim.push(toSlim(ind, slug));
    byCategory[ind.category] = (byCategory[ind.category] ?? 0) + 1;
    if (!ind.revoked) active += 1;
  }
  const writtenShards = new Set();
  for (const shard of [...shards.keys()].sort()) {
    const bodies = shards.get(shard);
    // Stable key order so the shard only changes when an indicator body does.
    const ordered = {};
    for (const key of Object.keys(bodies).sort()) ordered[key] = bodies[key];
    writeCompactJsonIfChanged(join(OUT, 'indicators', `${shard}.json`), ordered);
    writtenShards.add(`${shard}.json`);
  }
  for (const existing of readdirSync(join(OUT, 'indicators'))) {
    if (existing.endsWith('.json') && !writtenShards.has(existing)) {
      unlinkSync(join(OUT, 'indicators', existing));
    }
  }

  const index = {
    source: staged.source,
    sourceUrl: staged.sourceUrl,
    collectionId: staged.collectionId,
    collectionUrl: staged.collectionUrl,
    description: staged.description,
    license: staged.license,
    syncedAt: staged.syncedAt,
    counts: {
      indicators: indicators.length,
      active,
      revoked: indicators.length - active,
      byCategory,
    },
    indicators: slim,
  };
  writeCompactJsonIfChanged(join(OUT, 'index.json'), index, { ignoreKeys: ['syncedAt'] });

  console.log(`    ✔ index.json (${indicators.length} indicators, ${active} active) + ${shards.size} shard(s)`);
  for (const [cat, n] of Object.entries(byCategory).sort((a, b) => b[1] - a[1])) {
    console.log(`      ${cat.padEnd(10)} ${String(n).padStart(3)}`);
  }
}

// Only build when invoked directly — the shard helpers are imported by the
// parity test, which must not wipe/rebuild the manifest on import.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();