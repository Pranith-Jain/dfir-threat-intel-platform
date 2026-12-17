#!/usr/bin/env node
/**
 * Mirror CyberView from its SOURCE REPO (https://github.com/CyberViewTools/CyberView)
 * into public/data/cyberview/.
 *
 * LICENCE CHANGE (2026-11-22): upstream was relicensed proprietary repo-wide
 * ("Relicense CyberView as proprietary", commit on Nov 22 2026). We keep the
 * already-committed `source/` snapshot and our own re-implemented SPA pages,
 * but this sync NO LONGER copies upstream HTML/JS/CSS into `source/` — do not
 * expand the vendored content. Data files produced by the upstream build are
 * still mirrored from the public feed; no upstream code is added.
 *
 * REA captured the five rendered upstream pages; the repo README explains the
 * split: code lives on `main`, facts live on the `data` branch mounted at
 * ./data, and `node scripts/build.mjs --quarantine` rebuilds site/data/*.json.
 * We clone both branches shallowly, run that exact upstream build, and read
 * its output. Branch SHAs are recorded in manifest.json so the scheduled
 * workflow can skip the clone entirely when nothing changed upstream.
 *
 * Churn control: every mirrored file goes through writeCompactJsonIfChanged,
 * so a quiet tick commits nothing; `events.jsonl` is parsed straight from the
 * temp clone and never committed (it duplicated events.json byte-for-byte),
 * and `events.json` carries only the factual fields the globe reads (the
 * upstream prose fields are licence-stripped anyway). The monthly archive
 * shards are no longer mirrored — they were unused and ~6 MB each.
 *
 * The NVD "All CVEs" files (site/data/cve/*) are produced by a separate hourly
 * upstream workflow and are not part of this repo build, so those two files
 * are still taken from the published Pages site.
 *
 * Output: public/data/cyberview/** (+ manifest.json)
 * Run:    node scripts/sync-cyberview.mjs [--force]
 */
import { execFileSync } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
  rmSync,
  cpSync,
  mkdtempSync,
  readdirSync,
  unlinkSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { writeJsonIfChanged, writeCompactJsonIfChanged } from './lib/write-if-changed.mjs';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const OUT = join(ROOT, 'public', 'data', 'cyberview');
const REPO = 'CyberViewTools/CyberView';
const API = `https://api.github.com/repos/${REPO}`;
const PAGES = 'https://cyberview.tools';
const UA = 'Mozilla/5.0 (compatible; pranithjain-sync/1.0; +https://pranithjain.qzz.io)';
const FORCE = process.argv.includes('--force');
const FORCE_SOURCE = process.argv.includes('--force-source');

const EVENTS_JSONL = 'data/archive/events.jsonl';
const BUILT_FILES = [
  'data/feed.json',
  'data/feed.xml',
  'data/trends.json',
  'data/tabletop.json',
  'data/workbench.json',
  'data/health.json',
  'data/chat.json',
  'data/ops.json',
  'data/archive/index.json',
  'data/archive/search.json',
  'data/archive/kev.json',
];
const PAGES_FILES = [
  'data/cve/index.json', // separate hourly upstream CVE workflow
  'data/cve/recent.json',
];
const EVENTS_JSON = 'data/events.json';
const DOCS_JSON = 'data/docs.json';

function git(args, cwd, timeout = 300_000) {
  return execFileSync('git', args, { cwd, encoding: 'utf8', timeout, stdio: ['ignore', 'pipe', 'pipe'] });
}
async function fetchText(url, attempts = 2) {
  let last;
  for (let i = 0; i < attempts; i++) {
    try {
      const res = await fetch(url, {
        headers: {
          'user-agent': UA,
          accept: 'application/json,*/*',
          ...(process.env.GITHUB_TOKEN ? { authorization: `Bearer ${process.env.GITHUB_TOKEN}` } : {}),
        },
        signal: AbortSignal.timeout(45_000),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return await res.text();
    } catch (e) {
      last = e;
    }
  }
  throw new Error(`${url}: ${last?.message ?? 'fetch failed'}`);
}
async function branchSha(branch) {
  try {
    const data = JSON.parse(await fetchText(`${API}/branches/${branch}`));
    return String(data.commit?.sha ?? '');
  } catch (e) {
    console.log(`  ! could not read upstream ${branch} SHA (${e.message})`);
    return '';
  }
}
function previous() {
  try {
    return JSON.parse(readFileSync(join(OUT, 'manifest.json'), 'utf8'));
  } catch {
    return {};
  }
}

/** Write text only when it differs (the upstream feed.xml is copied verbatim). */
function writeTextIfChanged(file, text) {
  if (existsSync(file) && readFileSync(file, 'utf8') === text) return false;
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, text);
  return true;
}

/**
 * Only factual fields used by the unified globe adapter (src/lib/unified-globe.ts).
 * Licence boundary: prose fields (summary/plain/exec/action/…) are never shipped.
 */
function slimEvent(e) {
  const out = {};
  const keep = [
    'id',
    'title',
    'category',
    'severity',
    'status',
    'date',
    'first_seen',
    'updated_at',
    'org',
    'sector',
    'country',
    'place',
    'lat',
    'lng',
    'tags',
    'cves',
    'source_tier',
  ];
  for (const k of keep) if (e[k] !== undefined) out[k] = e[k];
  if (Array.isArray(e.sources)) {
    out.sources = e.sources
      .filter((s) => s && typeof s === 'object')
      .map((s) => ({
        ...(s.name ? { name: s.name } : {}),
        ...(s.url ? { url: s.url } : {}),
        ...(s.published ? { published: s.published } : {}),
      }));
  }
  if (e.validation && typeof e.validation === 'object') {
    out.validation = {
      ...(e.validation.state ? { state: e.validation.state } : {}),
      ...(e.validation.note ? { note: e.validation.note } : {}),
    };
  }
  return out;
}

function writeEventsJson(rawEvents) {
  if (!Array.isArray(rawEvents) || rawEvents.length === 0) return false;
  const slim = rawEvents
    .map(slimEvent)
    .sort((a, b) => String(b.date ?? '').localeCompare(String(a.date ?? '')) || String(a.id ?? '').localeCompare(String(b.id ?? '')));
  return writeCompactJsonIfChanged(join(OUT, EVENTS_JSON), slim);
}

async function main() {
  const [mainSha, dataSha] = await Promise.all([branchSha('main'), branchSha('data')]);
  const prev = previous();
  if (
    !FORCE &&
    mainSha &&
    dataSha &&
    prev?.upstream?.mainSha === mainSha &&
    prev?.upstream?.dataSha === dataSha &&
    existsSync(join(OUT, 'data', 'bundle.json')) &&
    existsSync(join(OUT, 'data', 'docs.json'))
  ) {
    console.log(`  ✓ upstream unchanged (main ${mainSha.slice(0, 7)}, data ${dataSha.slice(0, 7)}) — skipping sync\n`);
    return;
  }

  const tmp = mkdtempSync(join(tmpdir(), 'cyberview-sync-'));
  const mirrored = new Set();
  let builtAt = '';
  let archiveEvents = null;
  // Read the generated bundle from the temp clone: it feeds the compact docs
  // sidecar but is deliberately NOT copied into public/data (licence posture).
  let bundleData = null;
  try {
    if (mainSha && dataSha) {
      console.log('  cloning upstream (shallow) and running its data build');
      git(['clone', '--depth', '1', '--branch', 'main', `https://github.com/${REPO}.git`, 'repo'], tmp);
      const repo = join(tmp, 'repo');
      git(['fetch', '--depth', '1', 'origin', 'data'], repo);
      execFileSync(process.execPath, ['scripts/data-branch.mjs', 'ensure'], { cwd: repo, encoding: 'utf8', timeout: 120_000 });
      execFileSync(process.execPath, ['scripts/build.mjs', '--quarantine'], { cwd: repo, encoding: 'utf8', timeout: 300_000, stdio: ['ignore', 'pipe', 'pipe'] });
      mkdirSync(OUT, { recursive: true });

      for (const rel of BUILT_FILES) {
        const src = join(repo, 'site', rel);
        if (!existsSync(src)) continue;
        const dest = join(OUT, rel);
        if (rel.endsWith('.json')) {
          try {
            const parsed = JSON.parse(readFileSync(src, 'utf8'));
            writeCompactJsonIfChanged(dest, parsed);
            mirrored.add(rel);
          } catch (e) {
            console.log(`  ! ${rel}: invalid JSON from upstream build (${e.message}) — keeping previous copy`);
          }
        } else {
          writeTextIfChanged(dest, readFileSync(src, 'utf8'));
          mirrored.add(rel);
        }
      }

      // Parse events.jsonl from the transient clone into the slim factual
      // events.json; never copy the raw JSONL into public/data.
      const jsonlSrc = join(repo, 'site', EVENTS_JSONL);
      if (existsSync(jsonlSrc)) {
        archiveEvents = readFileSync(jsonlSrc, 'utf8')
          .split('\n')
          .filter(Boolean)
          .map((line) => JSON.parse(line));
      }

      const clonedBundle = join(repo, 'site', 'data', 'bundle.json');
      if (existsSync(clonedBundle)) bundleData = JSON.parse(readFileSync(clonedBundle, 'utf8'));
      try {
        builtAt = String(JSON.parse(readFileSync(join(repo, 'site', 'data', 'manifest.json'), 'utf8')).built_at ?? '');
      } catch {
        /* optional */
      }

      // The upstream repository is proprietary (all rights reserved). Keep
      // the already-committed source/ snapshot as a historical port reference
      // but do NOT copy new upstream HTML/JS/CSS into it.
      if (FORCE_SOURCE) {
        const srcSite = join(repo, 'site');
        const srcOut = join(OUT, 'source');
        mkdirSync(srcOut, { recursive: true });
        for (const entry of readdirSync(srcSite, { withFileTypes: true })) {
          if (entry.name === 'data') continue;
          const from = join(srcSite, entry.name);
          const to = join(srcOut, entry.name);
          try {
            cpSync(from, to, { recursive: entry.isDirectory() });
          } catch {
            /* best effort per entry */
          }
        }
      } else {
        console.log('  ! source/ mirroring disabled since the upstream proprietary relicence (--force-source to override)');
      }
    } else {
      console.log('  ! SHA lookup unavailable — falling back to published Pages files');
    }
  } catch (e) {
    console.log(`  ! repo build failed (${e.message}) — keeping previous mirror where available`);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }

  // Retire legacy files that duplicated data or were never consumed: the raw
  // JSONL (equivalent to events.json), monthly archive shards (~6 MB each),
  // and the embedded proprietary bundle snapshot is left untouched.
  for (const legacy of [EVENTS_JSONL]) {
    const p = join(OUT, legacy);
    if (existsSync(p)) unlinkSync(p);
  }
  try {
    for (const name of readdirSync(join(OUT, 'data', 'archive'))) {
      if (/^\d{4}-\d{2}\.json$/.test(name)) unlinkSync(join(OUT, 'data', 'archive', name));
    }
  } catch {
    /* archive dir absent — fine */
  }

  // JSON Lines -> slim factual events.json (the home page plots every event
  // without a map lib). If the upstream build did not run, keep the previous
  // events.json as-is.
  if (archiveEvents?.length) {
    writeEventsJson(archiveEvents);
    mirrored.add(EVENTS_JSON);
  } else if (existsSync(join(OUT, EVENTS_JSON))) {
    mirrored.add(EVENTS_JSON);
  }

  // Files produced by the separate upstream hourly CVE workflow.
  for (const rel of PAGES_FILES) {
    try {
      const body = await fetchText(`${PAGES}/${rel}`);
      const parsed = JSON.parse(body);
      writeCompactJsonIfChanged(join(OUT, rel), parsed);
      mirrored.add(rel);
    } catch (e) {
      console.log(`  ! ${rel} unavailable (${e.message})${existsSync(join(OUT, rel)) ? ' — keeping previous copy' : ''}`);
      if (existsSync(join(OUT, rel))) mirrored.add(rel);
    }
  }

  let stats = {};
  try {
    const bundle = bundleData ?? JSON.parse(readFileSync(join(OUT, 'data', 'bundle.json'), 'utf8'));
    let archiveIndex = null;
    try {
      archiveIndex = JSON.parse(readFileSync(join(OUT, 'data', 'archive', 'index.json'), 'utf8'));
    } catch {
      /* archive index optional after the monthly shard retirement */
    }
    // Compact side-car for the unified globe. The 3 MB bundle already ships,
    // but the brief/insight panels should not force a second large download.
    // Structured fields + short factual guidance only; long upstream prose
    // bodies (pattern narratives, ripple paragraphs) are deliberately omitted.
    const docs = bundle.docs ?? {};
    const compactDocs = {
      builtAt: bundle.built_at ?? null,
      brief: docs['brief/latest']
        ? {
            generatedAt: docs['brief/latest'].generated_at,
            date: docs['brief/latest'].date,
            headline: docs['brief/latest'].headline,
            plainSummary: docs['brief/latest'].plain_summary,
            items: (docs['brief/latest'].items ?? []).map((i) => ({
              title: i.title,
              why: i.why,
              action: i.action,
              eventId: i.event_id,
            })),
          }
        : null,
      insights: docs['analysis/latest']
        ? {
            generatedAt: docs['analysis/latest'].generated_at,
            summary: docs['analysis/latest'].summary,
            patterns: (docs['analysis/latest'].patterns ?? []).map((p) => ({
              id: p.id,
              title: p.title,
              kind: p.kind,
              confidence: p.confidence,
              caveat: p.caveat,
              eventIds: p.event_ids ?? [],
              chain: p.chain ?? [],
            })),
            ripples: (docs['analysis/ripples']?.items ?? []).map((r) => ({
              eventId: r.event_id,
              basis: r.basis,
              watchFor: r.watch_for ?? [],
              whoShouldCare: r.who_should_care ?? [],
            })),
          }
        : null,
      wire: docs['wire/latest']
        ? {
            builtAt: docs['wire/latest'].built_at,
            items: (docs['wire/latest'].items ?? []).slice(0, 30).map((i) => ({
              id: i.id,
              title: i.title,
              url: i.url,
              at: i.at,
              publishers: i.publishers,
              sources: i.sources ?? [],
              exploited: !!i.exploited,
            })),
          }
        : null,
      kev: (bundle.kev ?? []).map((k) => ({
        cve: k.cve ?? k.id,
        name: k.name,
        added: k.added,
        due: k.due,
        cvss: k.cvss,
        epss: k.epss,
        ransomware: !!k.ransomware,
        product: k.product,
        vendor: k.affected?.[0]?.vendor ?? null,
      })),
    };
    writeCompactJsonIfChanged(join(OUT, DOCS_JSON), compactDocs, { ignoreKeys: ['builtAt'] });
    mirrored.add(DOCS_JSON);
    stats = {
      events: bundle.events?.length ?? archiveEvents?.length ?? 0,
      kev: bundle.kev?.length ?? 0,
      archiveTotal: archiveIndex?.total ?? 0,
      docs: Object.keys(bundle.docs ?? {}),
    };
  } catch {
    /* best effort */
  }

  const manifest = {
    generatedAt: new Date().toISOString(),
    upstream: {
      repo: `https://github.com/${REPO}`,
      site: PAGES,
      mainSha,
      dataSha,
      builtAt,
      licence: 'Proprietary (all rights reserved since 2026-11-22). source/ snapshot retained but no longer expanded.',
    },
    files: [...mirrored].sort(),
    stats,
  };
  writeJsonIfChanged(join(OUT, 'manifest.json'), manifest);
  console.log(
    `  ✓ mirrored ${manifest.files.length} files · ${stats.events ?? 0} map events · SHA ${mainSha.slice(0, 7)}/${dataSha.slice(0, 7)}\n`
  );
}

const invoked = process.argv[1] && pathToFileURL(process.argv[1]).href === pathToFileURL(fileURLToPath(import.meta.url)).href;
if (invoked)
  main().catch((e) => {
    console.error(`cyberview sync failed: ${e.message}`);
    process.exit(1);
  });
