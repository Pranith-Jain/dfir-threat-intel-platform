#!/usr/bin/env node
/**
 * Sync the intel-sauron-ai/artex_intel IOC feed into public/data/artex-intel/.
 *
 * Upstream is a MIT-licensed public lookup of exact indicator values taken
 * from public reporting on ARTEX, related tools and associated campaigns
 * (github.com/intel-sauron-ai/artex_intel; refreshed every 6 hours by a
 * GitHub Actions job). Café Security Research indicators are CC BY 4.0;
 * ThreatDefence indicators are MIT.
 *
 * Upstream publishes four machine-readable files at the repo root:
 *   - artex_iocs.csv   indicator,type,priority,context,attack,source_id,
 *                      source_url,reported,review_by,snapshot (3,500+ rows)
 *   - sources.csv      the source register (id, description, url, counts)
 *   - reports.json     source id -> canonical report URL
 *   - coverage.json    per-source observation counts + priority totals
 *
 * Site data (public/data/artex-intel/, committed deliverable):
 *   index.json   stats, priority/type/source breakdowns, coverage, reports,
 *                source register, upstream licence facts and caveat
 *   iocs.json    every indicator row (compact JSON, exact values preserved)
 *
 * Semantics preserved from upstream: a match is a lead for investigation,
 * NOT a blocklist verdict. Existing evidence and priorities stay; new values
 * start at P3. Do not invent or defang values here — mirror them verbatim.
 *
 * Offline rebuild:  node scripts/sync-artex-intel.mjs --source <dir>
 * Default:          node scripts/sync-artex-intel.mjs
 */
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve as resolvePath } from 'node:path';
import { fileURLToPath } from 'node:url';
import { writeCompactJsonIfChanged, writeJsonIfChanged } from './lib/write-if-changed.mjs';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const OUT = join(ROOT, 'public', 'data', 'artex-intel');
const RAW_BASE = 'https://raw.githubusercontent.com/intel-sauron-ai/artex_intel/main';
const REPO_URL = 'https://github.com/intel-sauron-ai/artex_intel';
const UA = 'Mozilla/5.0 (compatible; pranithjain-sync/1.0; +https://pranithjain.qzz.io)';

const argValue = (flag) => {
  const i = process.argv.indexOf(flag);
  return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : null;
};
const SOURCE_DIR = argValue('--source');

async function fetchText(name) {
  if (SOURCE_DIR) {
    const p = join(resolvePath(SOURCE_DIR), name);
    if (!existsSync(p)) throw new Error(`missing local source file: ${p}`);
    return readFileSync(p, 'utf8');
  }
  const url = `${RAW_BASE}/${name}`;
  const res = await fetch(url, {
    headers: { 'user-agent': UA, accept: '*/*' },
    signal: AbortSignal.timeout(30_000),
  });
  if (!res.ok) throw new Error(`fetch failed: ${url} -> ${res.status} ${res.statusText}`);
  return await res.text();
}

/**
 * Minimal RFC-4180 CSV parser (quoted fields, escaped quotes, embedded
 * newlines and CRLF). Returns an array of string arrays.
 */
export function parseCsv(text) {
  const rows = [];
  let row = [];
  let field = '';
  let inQuotes = false;
  const src = String(text ?? '').replace(/^\uFEFF/, '');
  for (let i = 0; i < src.length; i += 1) {
    const ch = src[i];
    if (inQuotes) {
      if (ch === '"') {
        if (src[i + 1] === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }
    if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(field);
      field = '';
    } else if (ch === '\n' || ch === '\r') {
      if (ch === '\r' && src[i + 1] === '\n') i += 1;
      row.push(field);
      field = '';
      if (row.length > 1 || row[0] !== '') rows.push(row);
      row = [];
    } else {
      field += ch;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    if (row.length > 1 || row[0] !== '') rows.push(row);
  }
  return rows;
}

function parseCsvObjects(text) {
  const rows = parseCsv(text);
  if (rows.length === 0) return [];
  const header = rows[0].map((h) => h.trim());
  return rows
    .slice(1)
    .filter((r) => r.some((c) => c.trim() !== ''))
    .map((r) => {
      const obj = {};
      for (let i = 0; i < header.length; i += 1) obj[header[i]] = (r[i] ?? '').trim();
      return obj;
    });
}

const splitTokens = (s) => String(s ?? '').trim().split(/\s+/).filter(Boolean);

/** Map a raw CSV row into the site's slim indicator shape. Pure. */
export function mapIocRow(row) {
  return {
    indicator: row.indicator ?? '',
    type: row.type ?? '',
    priority: row.priority ?? '',
    context: row.context ?? '',
    attack: splitTokens(row.attack),
    sourceId: row.source_id ?? '',
    sourceIds: splitTokens(row.source_id),
    sourceUrl: row.source_url ?? '',
    reported: row.reported ?? '',
    reviewBy: row.review_by ?? '',
    snapshot: row.snapshot ?? '',
  };
}

/** Map a raw sources.csv row into the site's source-register shape. Pure. */
export function mapSourceRow(row) {
  return {
    id: row.id ?? '',
    description: row.description ?? '',
    url: row.url ?? '',
    lookupValues: Number.parseInt(row.lookup_values || '0', 10) || 0,
    contextValues: Number.parseInt(row.context_values || '0', 10) || 0,
  };
}

/** Build the full site dataset from the four upstream files. Pure. */
export function buildDataset({ iocsCsv, sourcesCsv, reportsJson, coverageJson }) {
  const rawIocs = parseCsvObjects(iocsCsv);
  const iocs = rawIocs.map(mapIocRow).filter((r) => r.indicator && r.type);
  const sources = parseCsvObjects(sourcesCsv).map(mapSourceRow).filter((s) => s.id);

  const byType = {};
  const byPriority = {};
  const bySource = {};
  const attackTechniques = new Set();
  const snapshots = new Set();
  let withAttack = 0;
  let withReported = 0;
  let withReviewBy = 0;

  for (const row of iocs) {
    byType[row.type] = (byType[row.type] || 0) + 1;
    byPriority[row.priority] = (byPriority[row.priority] || 0) + 1;
    for (const id of row.sourceIds) bySource[id] = (bySource[id] || 0) + 1;
    if (row.attack.length > 0) withAttack += 1;
    for (const t of row.attack) attackTechniques.add(t);
    if (row.reported) withReported += 1;
    if (row.reviewBy) withReviewBy += 1;
    if (row.snapshot) snapshots.add(row.snapshot);
  }

  const sortCounts = (obj) =>
    Object.fromEntries(Object.entries(obj).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])));
  const snapshotList = [...snapshots].sort();

  let reports = null;
  try {
    const parsed = JSON.parse(reportsJson);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) reports = parsed;
  } catch {
    /* optional */
  }
  let coverage = null;
  try {
    const parsed = JSON.parse(coverageJson);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) coverage = parsed;
  } catch {
    /* optional */
  }

  const index = {
    generatedAt: new Date().toISOString(),
    upstream: {
      repo: 'intel-sauron-ai/artex_intel',
      repoUrl: REPO_URL,
      license: 'MIT (Café Security Research indicators CC BY 4.0; ThreatDefence indicators MIT)',
      csvUrl: `${RAW_BASE}/artex_iocs.csv`,
      sourcesUrl: `${RAW_BASE}/sources.csv`,
      reportsUrl: `${RAW_BASE}/reports.json`,
      coverageUrl: `${RAW_BASE}/coverage.json`,
      refresh: 'GitHub Actions every 6 hours (00:17, 06:17, 12:17, 18:17 UTC)',
      caveat:
        'Exact values from reporting on ARTEX, related tools and associated campaigns. A match is a lead for investigation; some entries describe shared infrastructure, legitimate clients or historical addresses. Do not use the full feed as a blocklist.',
    },
    stats: {
      total: iocs.length,
      byType: sortCounts(byType),
      byPriority: sortCounts(byPriority),
      bySource: sortCounts(bySource),
      attackTechniques: [...attackTechniques].sort(),
      withAttack,
      withReported,
      withReviewBy,
      snapshots: snapshotList,
      latestSnapshot: snapshotList[snapshotList.length - 1] || null,
      sourceCount: sources.length,
    },
    coverage,
    reports,
    sources,
  };

  return { index, iocs };
}

async function main() {
  const [iocsCsv, sourcesCsv, reportsJson, coverageJson] = await Promise.all([
    fetchText('artex_iocs.csv'),
    fetchText('sources.csv'),
    fetchText('reports.json').catch(() => '{}'),
    fetchText('coverage.json').catch(() => '{}'),
  ]);
  const { index, iocs } = buildDataset({ iocsCsv, sourcesCsv, reportsJson, coverageJson });
  writeJsonIfChanged(join(OUT, 'index.json'), index);
  writeCompactJsonIfChanged(join(OUT, 'iocs.json'), iocs);
  console.log(
    `  artex-intel: ${iocs.length} indicators, ${index.sources.length} sources, ` +
      `${index.stats.attackTechniques.length} ATT&CK techniques`
  );
}

if (process.argv[1]?.endsWith('sync-artex-intel.mjs')) {
  main().catch((e) => {
    console.error(e);
    process.exit(1);
  });
}
