#!/usr/bin/env node
/**
 * Mirror the public "Rulehound MITRE ATT&CK Detection Rules Catalog" Google
 * Sheet into a searchable catalog under public/data/rulehound/.
 *
 * REA confirmed the source is a public, keyless Google Sheet
 * (docs.google.com/spreadsheets/u/0/d/1P47…/htmlview) with a Summary tab plus
 * one tab per MITRE ATT&CK tactic. The htmlview is a virtualised grid, but the
 * standard `export?format=csv&gid=<gid>` endpoint returns the full table as
 * plain CSV without a key — that is the surface this script mirrors.
 *
 * A rule can appear in several tactic tabs (one rule maps to several
 * techniques), so rows are de-duplicated by Rule ID and the tactic list is
 * merged into `tactics[]`. The Summary tab's "Total Unique Rules" is the
 * authoritative count and is checked against the merged result.
 *
 * Only metadata + upstream source links are stored: rule bodies continue to
 * live in their respective detection-rule repositories.
 *
 * Usage:
 *   node scripts/build-rulehound.mjs [--fixture <dir>]
 * `--fixture` reads pre-saved CSVs named `gid-0.csv`, `gid-<gid>.csv` from a
 * local directory instead of fetching (offline / test mode).
 *
 * Safe to run repeatedly — wipes public/data/rulehound/ on each run.
 */
import { writeFileSync, mkdirSync, rmSync, existsSync, readFileSync } from 'node:fs';
import { join, resolve as resolvePath } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = process.cwd();
const OUT = join(ROOT, 'public', 'data', 'rulehound');

const SHEET_ID = '1P47cptGeHkjCbmeWXQ7wiQavjTa6DgeZxRW9H6hC4sY';
const SHEET_URL = `https://docs.google.com/spreadsheets/d/${SHEET_ID}/htmlview#gid=0`;
const EXPORT_BASE = `https://docs.google.com/spreadsheets/d/${SHEET_ID}/export?format=csv&gid=`;
const SOURCE = 'Rulehound MITRE ATT&CK Detection Rules Catalog';
const LICENSE = 'Public Google Sheet — metadata and deep links only; rule bodies remain at their upstream repositories';

/** Split one CSV line, honouring quoted fields and "" escapes. */
export function parseCsvLine(line) {
  const out = [];
  let field = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inQuotes) {
      if (ch === '"') {
        if (line[i + 1] === '"') {
          field += '"';
          i++;
        } else inQuotes = false;
      } else field += ch;
      continue;
    }
    if (ch === '"') inQuotes = true;
    else if (ch === ',') {
      out.push(field);
      field = '';
    } else if (ch !== '\r') field += ch;
  }
  out.push(field);
  return out;
}

/** Parse a whole CSV into records keyed by the (BOM-stripped) header row. */
export function parseCsv(text) {
  const rows = [];
  for (const line of String(text ?? '').split('\n')) {
    if (!line.trim()) continue;
    rows.push(parseCsvLine(line));
  }
  if (rows.length === 0) return [];
  const header = rows[0].map((h) => h.replace(/^\uFEFF/, '').trim());
  return rows.slice(1).map((r) => {
    const obj = {};
    header.forEach((h, i) => {
      if (h) obj[h] = (r[i] ?? '').trim();
    });
    return obj;
  });
}

function splitList(value) {
  return String(value ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

/** Map one CSV row from a tactic tab to the slim catalog shape. */
export function mapRule(row, tactic, tacticId) {
  const id = String(row['Rule ID'] ?? '').trim();
  if (!id) return null;
  const techniqueIds = splitList(row['Technique IDs']);
  const techniqueNames = splitList(row['Technique Names']);
  const tactics = tactic
    ? [{ tactic, tacticId: tacticId === '—' ? null : tacticId || null }]
    : [];
  return {
    id,
    title: String(row['Title'] ?? '').trim(),
    source: String(row['Source'] ?? '').trim() || 'Unknown',
    severity: String(row['Severity'] ?? '').trim() || 'unknown',
    platform: String(row['Platform / Log Source'] ?? '').trim(),
    created: String(row['Created'] ?? '').trim() || null,
    url: String(row['Source URL'] ?? '').trim() || null,
    ingestedAt: String(row['Ingested At'] ?? '').trim() || null,
    techniqueIds,
    techniqueNames,
    tactics,
  };
}

/** Merge the same Rule ID appearing in multiple tactic tabs. */
export function mergeRule(existing, incoming) {
  const byTactic = new Map(existing.tactics.map((t) => [t.tactic, t]));
  for (const t of incoming.tactics) if (!byTactic.has(t.tactic)) byTactic.set(t.tactic, t);
  existing.tactics = [...byTactic.values()];
  for (const v of incoming.techniqueIds) if (!existing.techniqueIds.includes(v)) existing.techniqueIds.push(v);
  for (const v of incoming.techniqueNames) if (!existing.techniqueNames.includes(v)) existing.techniqueNames.push(v);
  // Prefer whichever row carries the richer metadata.
  if (!existing.platform && incoming.platform) existing.platform = incoming.platform;
  if (!existing.description && incoming.description) existing.description = incoming.description;
  return existing;
}

function countBy(rows, key) {
  const out = {};
  for (const r of rows) {
    const v = r[key] || 'unknown';
    out[v] = (out[v] ?? 0) + 1;
  }
  return Object.fromEntries(Object.entries(out).sort((a, b) => b[1] - a[1]));
}

const args = process.argv.slice(2);
function argValue(name) {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : null;
}
const FIXTURE = argValue('--fixture');

async function loadCsv(gid) {
  if (FIXTURE) return readFileSync(join(FIXTURE, `gid-${gid}.csv`), 'utf8');
  const res = await fetch(`${EXPORT_BASE}${encodeURIComponent(gid)}`, {
    headers: { 'user-agent': 'pranithjain.qzz.io rulehound mirror (read-only)' },
    signal: AbortSignal.timeout(45_000),
  });
  if (!res.ok) throw new Error(`sheet ${gid}: HTTP ${res.status} ${res.statusText}`);
  return await res.text();
}

function parseSummary(text) {
  // Use raw rows: the Summary sheet has several different header rows.
  const raw = [];
  for (const line of String(text ?? '').split('\n')) {
    if (!line.trim()) continue;
    raw.push(parseCsvLine(line));
  }
  const findRowIndex = (firstCell) =>
    raw.findIndex((r) => (r[0] ?? '').replace(/^\uFEFF/, '').trim() === firstCell);

  const syncedIndex = findRowIndex('Last Checked / Synced (UTC)');
  const syncedAt = syncedIndex >= 0 ? (raw[syncedIndex][1] ?? '').trim() : null;
  const totalIndex = syncedIndex >= 0 ? Number(String(raw[syncedIndex][3] ?? '').replace(/[^0-9]/g, '')) : NaN;

  const tabs = [];
  const tabsIndex = findRowIndex('MITRE ATT&CK Tactic');
  if (tabsIndex >= 0) {
    for (let i = tabsIndex + 1; i < raw.length; i++) {
      const r = raw[i];
      if (!r || !r[0] || !r[0].trim()) break;
      tabs.push({
        tactic: r[0].trim(),
        tacticId: r[1]?.trim() || null,
        rows: Number(r[2]?.replace(/[^0-9]/g, '') ?? 0),
        name: (r[3] ?? r[0]).trim(),
        gid: null, // filled from the htmlview page's explicit gid map below
      });
    }
  }

  const sources = [];
  const sourcesIndex = findRowIndex('Rule Source');
  if (sourcesIndex >= 0) {
    for (let i = sourcesIndex + 1; i < raw.length; i++) {
      const r = raw[i];
      if (!r || !r[0] || !r[0].trim()) break;
      sources.push({ name: r[0].trim(), rules: Number(r[1]?.replace(/[^0-9]/g, '') ?? 0), commit: r[2]?.trim() || null });
    }
  }

  return { syncedAt, total: Number.isFinite(totalIndex) ? totalIndex : null, tabs, sources };
}

// GIDs are stable sheet-internal ids, captured from the htmlview page. The
// Summary CSV deliberately omits them, so they live here.
const TAB_GIDS = {
  'Reconnaissance': '10516803',
  'Resource Development': '457923572',
  'Initial Access': '9831728',
  'Execution': '810426169',
  'Persistence': '1086838642',
  'Privilege Escalation': '934885095',
  'Stealth': '1283159271',
  'Defense Impairment': '945408554',
  'Credential Access': '45684962',
  'Discovery': '302447098',
  'Lateral Movement': '277302657',
  'Collection': '716531833',
  'Command and Control': '918729630',
  'Exfiltration': '1392556665',
  'Impact': '1838645842',
  'Unmapped': '1590375513',
};

export async function buildIndex(fetchCsv) {
  const summary = parseSummary(await fetchCsv('0'));
  if (!summary.tabs.length) throw new Error('Summary tab has no tactic rows');
  if (!summary.total) throw new Error('Summary tab has no total rule count');

  const rules = new Map();
  let tabRows = 0;
  for (const tab of summary.tabs) {
    tab.gid = tab.name === 'Summary' ? '0' : TAB_GIDS[tab.name] ?? null;
    if (!tab.gid) throw new Error(`no gid known for tab '${tab.name}'`);
    const text = await fetchCsv(tab.gid);
    const rows = parseCsv(text);
    if (rows.length === 0) throw new Error(`tab '${tab.name}' produced no rows`);
    tabRows += rows.length;
    for (const row of rows) {
      const rule = mapRule(row, tab.tactic, tab.tacticId);
      if (!rule) continue;
      const prev = rules.get(rule.id);
      if (prev) mergeRule(prev, rule);
      else rules.set(rule.id, rule);
    }
  }

  const all = [...rules.values()].sort((a, b) => {
    const d = String(b.created ?? '').localeCompare(String(a.created ?? ''));
    return d || a.title.localeCompare(b.title);
  });
  if (all.length < 10_000) {
    throw new Error(`expected ≥10000 unique rules, got ${all.length}`);
  }
  if (summary.total && Math.abs(all.length - summary.total) > Math.max(25, summary.total * 0.02)) {
    throw new Error(`unique rule count ${all.length} diverges from Summary total ${summary.total}`);
  }

  return {
    source: SOURCE,
    sourceUrl: SHEET_URL,
    sheetId: SHEET_ID,
    license: LICENSE,
    builtAt: new Date().toISOString().slice(0, 10),
    syncedAt: summary.syncedAt,
    about:
      'Detection rules from seven open-source rule repositories, mapped to MITRE ATT&CK tactics and techniques. A rule may appear under several tactics; entries are de-duplicated by Rule ID and the full tactic list is retained.',
    counts: {
      rules: all.length,
      tabRows,
      tabs: summary.tabs.length,
      techniques: new Set(all.flatMap((r) => r.techniqueIds)).size,
      sources: all.length ? countBy(all, 'source') : {},
      severities: all.length ? countBy(all, 'severity') : {},
    },
    tabs: summary.tabs.map(({ tactic, tacticId, rows, name, gid }) => ({
      tactic,
      tacticId,
      rows,
      name,
      gid,
      url: `https://docs.google.com/spreadsheets/d/${SHEET_ID}/htmlview#gid=${gid}`,
    })),
    ruleSources: summary.sources,
    rules: all,
  };
}

async function main() {
  const idx = await buildIndex(loadCsv);
  if (existsSync(OUT)) rmSync(OUT, { recursive: true });
  mkdirSync(OUT, { recursive: true });
  // Compact JSON: ~12k rules with pretty-printing would be ~8.7 MB. Keeping
  // it on one line halves the wire size while the SPA still does a single
  // asset fetch and filters client-side.
  writeFileSync(join(OUT, 'index.json'), JSON.stringify(idx) + '\n');
  console.log(
    `[rulehound] rules=${idx.counts.rules} tabRows=${idx.counts.tabRows} tabs=${idx.counts.tabs} techniques=${idx.counts.techniques} syncedAt=${idx.syncedAt ?? 'n/a'}`,
  );
}

const isMain = (() => {
  if (typeof process === 'undefined' || !process.argv[1]) return false;
  try {
    return resolvePath(process.argv[1]) === fileURLToPath(import.meta.url);
  } catch {
    return false;
  }
})();
if (isMain) {
  main().catch((e) => {
    console.error(`[rulehound] build failed: ${e.message}`);
    process.exit(1);
  });
}
