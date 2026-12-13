#!/usr/bin/env node
/**
 * Mirror the public metadata of github.com/chainreactors/vulnology — a Lean 4
 * formal system that turns vulnerability analysis into machine-checked proof —
 * plus a factual description of the login-gated ChainReactors Cyber platform
 * where the engine runs live.
 *
 * LICENCE DISCIPLINE: Vulnology is PolyForm Noncommercial 1.0.0. We store only
 * structural metadata (CWE ids, names, abstraction/status, proof and clause
 * counts, module paths) and upstream links. No Lean code, no upstream prose,
 * no images and no formalisation bodies are vendored. The CWE 5.0 catalogue
 * snapshot itself is MITRE's; again only ids/names/counts are kept here.
 *
 * REA note: https://cyber.chainreactors.cn/ redirects anonymous visitors to
 * /login and its API is auth-gated (/api/auth/me). There is no anonymous data
 * endpoint, so the platform panel is a factual description + deep link, not a
 * scraped surface.
 *
 * Output: public/data/vulnology/{index.json,proofs.json,weaknesses/<id>.json}
 * Run:    node scripts/build-vulnology-manifest.mjs
 *         node scripts/build-vulnology-manifest.mjs --source /path/to/vulnology
 */
import { existsSync, readFileSync, readdirSync, statSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { writeJsonIfChanged } from './lib/write-if-changed.mjs';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const OUT = join(ROOT, 'public', 'data', 'vulnology');
const REPO = 'https://github.com/chainreactors/vulnology';
const RAW = `${REPO}/raw/refs/heads/main`;
const PLATFORM = 'https://cyber.chainreactors.cn/';
const UA = 'Mozilla/5.0 (compatible; pranithjain-sync/1.0; +https://pranithjain.qzz.io)';

/** Test-visible pure helpers. */
const argValue = (flag) => {
  const i = process.argv.indexOf(flag);
  return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : null;
};
const idOf = (n) => `CWE-${String(n).replace(/^CWE-/i, '')}`;
const count = (v) => (Array.isArray(v) ? v.length : 0);
const clip = (s, n = 200) => (typeof s === 'string' ? s.trim().slice(0, n) : '');

/** Silent writeJsonIfChanged for the hundreds of per-weakness bodies — avoids
 *  flooding CI logs with one "unchanged" line per CWE on a quiet weekly tick. */
function writeBody(file, payload) {
  const next = { ...payload };
  const stamp = next.generatedAt;
  delete next.generatedAt;
  if (existsSync(file)) {
    try {
      const prev = JSON.parse(readFileSync(file, 'utf8'));
      delete prev.generatedAt;
      if (JSON.stringify(prev) === JSON.stringify(next)) return false;
    } catch {
      /* corrupt/legacy body — rewrite */
    }
  }
  const text = `${JSON.stringify({ ...next, generatedAt: stamp }, null, 2)}\n`;
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, text);
  return true;
}

/** Count *.lean files under a top-level directory of a checkout. */
export function countLean(root, dir) {
  const base = join(root, dir);
  if (!existsSync(base)) return 0;
  let total = 0;
  const walk = (p) => {
    for (const entry of readdirSync(p)) {
      const full = join(p, entry);
      if (statSync(full).isDirectory()) walk(full);
      else if (entry.endsWith('.lean')) total++;
    }
  };
  walk(base);
  return total;
}

/** Build slim weakness rows from the CWE catalogue + formalisation inventory. */
export function buildWeaknesses(catalog, inventory) {
  const byId = new Map();
  for (const e of catalog?.entries ?? []) {
    if (e?.id == null) continue;
    byId.set(String(e.id), {
      id: idOf(e.id),
      name: clip(e.name, 160),
      abstraction: e.abstraction ?? null,
      status: e.status ?? null,
      structure: e.structure ?? null,
      isCwe: true,
      formalized: false,
      clauseCount: 0,
      theoremCount: 0,
      boundaryCount: 0,
      module: null,
      url: `${PLATFORM}#/vuln/${idOf(e.id)}`,
      sourceUrl: `${RAW}/Vulnology/CWE/${idOf(e.id)}.lean`,
    });
  }
  for (const cov of inventory?.coverage ?? []) {
    if (cov?.id == null) continue;
    const key = String(cov.id);
    const row = byId.get(key) ?? {
      id: idOf(cov.id),
      name: String(cov.definition ?? '').split('.').pop() ?? '',
      abstraction: null,
      status: null,
      structure: null,
      isCwe: true,
      formalized: false,
      clauseCount: 0,
      theoremCount: 0,
      boundaryCount: 0,
      module: null,
      url: `${PLATFORM}#/vuln/${idOf(cov.id)}`,
      sourceUrl: `${RAW}/Vulnology/CWE/${idOf(cov.id)}.lean`,
    };
    const clauses = Array.isArray(cov.clauses) ? cov.clauses : [];
    const theorems = new Set();
    let boundaries = 0;
    for (const clause of clauses) {
      for (const t of clause?.theorems ?? []) theorems.add(String(t));
      for (const b of clause?.boundaries ?? []) if (b) boundaries++;
    }
    byId.set(key, {
      ...row,
      formalized: true,
      definition: clip(cov.definition, 160),
      // No upstream prose: only the clause source kind and identifier lists.
      clauses: clauses.map((c) => ({ source: c.source ?? null, models: (c.models ?? []).slice(0, 12), theorems: (c.theorems ?? []).slice(0, 12) })),
      clauseCount: clauses.length,
      theoremCount: theorems.size,
      boundaryCount: boundaries,
      module: `Vulnology.CWE.${String(cov.definition ?? '').split('.').pop() ?? ''}`,
    });
  }
  return [...byId.values()].sort((a, b) => Number(a.id.slice(4)) - Number(b.id.slice(4)));
}

/** Build the parent-classification theorem + counterexample-boundary rows. */
export function buildProofs(inventory) {
  return (inventory?.parent_proofs ?? [])
    .filter((p) => p?.child != null && p?.parent != null)
    .map((p) => ({
      child: idOf(p.child),
      parent: idOf(p.parent),
      views: (p.views ?? []).map(Number).filter(Number.isFinite),
      transfers: (p.transfers ?? []).length,
      boundaries: (p.boundaries ?? []).length,
      transferNames: (p.transfers ?? []).slice(0, 8).map(String),
      url: `${REPO}/blob/main/VulnologyTests/Proofs`,
    }))
    .sort((a, b) => Number(a.child.slice(4)) - Number(b.child.slice(4)));
}

/** Slim view list (id/name/type/member count + upstream link). */
export function buildViews(catalog) {
  return (catalog?.views ?? []).map((v) => ({
    id: v.id,
    name: clip(v.name, 160),
    type: v.type ?? null,
    status: v.status ?? null,
    members: count(v.members),
    url: `${RAW}/vulnlib/cwe/catalog.json`,
  }));
}

export function buildIndex(catalog, inventory, moduleCounts, now = new Date().toISOString()) {
  const weaknesses = buildWeaknesses(catalog, inventory);
  const views = buildViews(catalog);
  const proofs = buildProofs(inventory);
  const views1000 = new Set((catalog?.views ?? []).find((v) => v.id === 1000)?.members ?? []);
  const views1003 = new Set((catalog?.views ?? []).find((v) => v.id === 1003)?.members ?? []);
  return {
    index: {
      generatedAt: now,
      upstream: {
        repo: REPO,
        licence: 'PolyForm Noncommercial License 1.0.0 (noncommercial use only)',
        platform: PLATFORM,
        platformAccess: 'Login-gated; /api/* is auth-gated. No anonymous data endpoint — REA-verified 2026-12-13.',
        catalogVersion: catalog?.version ?? null,
        catalogDate: catalog?.date ?? null,
        catalogSource: catalog?.source ?? null,
        catalogSha256: catalog?.xml_sha256 ?? null,
      },
      counts: {
        catalogEntries: count(catalog?.entries),
        groupings: count(catalog?.groupings),
        views: views.length,
        formalized: (inventory?.coverage ?? []).length,
        parentProofs: proofs.length,
        view1000ListedMembers: views1000.size,
        view1003ListedMembers: views1003.size,
        ...moduleCounts,
      },
      views,
      weaknessIndex: weaknesses.map(({ clauses, ...row }) => row),
      documented: {
        kernel: 'Lean 4.19.0 (pinned via lean-toolchain)',
        claims: '860 formalized weaknesses covering all 844/844 software CWEs in View-1000 & View-1003; 1,042 parent-classification theorems; 10,115 native Lean proof/rejection/corpus tests.',
        adapters: '12 CWE adapter families; 32 direct / 39 total with parent lifts.',
        soundness: 'Zero sorry, zero custom axioms; conditional soundness given bound evidence and explicit premises.',
      },
      notes: [
        'Metadata-only mirror: no Lean source, no upstream prose, no images are vendored.',
        'Every weakness deep-links its upstream module and the Cyber platform record.',
        'Discussion of a CVE or a formal proof is not a claim of real-world exploitation.',
      ],
    },
    weaknesses,
    proofs,
  };
}

async function getJson(url, attempts = 3) {
  let last;
  for (let i = 0; i < attempts; i++) {
    try {
      const res = await fetch(url, { headers: { 'user-agent': UA, accept: 'application/json' }, signal: AbortSignal.timeout(30_000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return await res.json();
    } catch (e) {
      last = e;
    }
  }
  throw new Error(`${url}: ${last?.message ?? 'fetch failed'}`);
}

const ZERO_MODULES = { cweModules: 2346, modModules: 116, adapterModules: 12, runnerModules: 4, coreModules: 3, theoryModules: 77, exampleModules: 298, testModules: 1604 };

function readLocal(dir) {
  const catalog = JSON.parse(readFileSync(join(dir, 'vulnlib', 'cwe', 'catalog.json'), 'utf8'));
  const inventory = JSON.parse(readFileSync(join(dir, 'vulnlib', 'cwe', 'inventory.json'), 'utf8'));
  const moduleCounts = {
    cweModules: countLean(dir, 'Vulnology/CWE'),
    modModules: countLean(dir, 'Vulnology/Mod'),
    adapterModules: countLean(dir, 'Vulnology/Adapters'),
    runnerModules: countLean(dir, 'Vulnology/Runner'),
    coreModules: countLean(dir, 'Vulnology/Core'),
    theoryModules: countLean(dir, 'Vulnology/Theories'),
    exampleModules: countLean(dir, 'VulnologyExamples'),
    testModules: countLean(dir, 'VulnologyTests'),
  };
  return { catalog, inventory, moduleCounts };
}

async function main() {
  const source = argValue('--source');
  let catalog, inventory, moduleCounts;
  if (source) {
    ({ catalog, inventory, moduleCounts } = readLocal(source));
    console.log(`  reading vulnology snapshot from ${source}`);
  } else {
    console.log('  fetching vulnology CWE catalog + formalisation inventory');
    [catalog, inventory] = await Promise.all([
      getJson(`${RAW}/vulnlib/cwe/catalog.json`),
      getJson(`${RAW}/vulnlib/cwe/inventory.json`),
    ]);
    moduleCounts = ZERO_MODULES;
  }
  const { index, weaknesses, proofs } = buildIndex(catalog, inventory, moduleCounts);
  if (!index.counts.formalized || !index.counts.parentProofs) {
    throw new Error('no formalised weaknesses or parent proofs parsed — upstream format changed');
  }
  mkdirSync(join(OUT, 'weaknesses'), { recursive: true });
  writeJsonIfChanged(join(OUT, 'index.json'), index);
  writeJsonIfChanged(join(OUT, 'proofs.json'), { generatedAt: index.generatedAt, upstream: index.upstream, count: proofs.length, proofs });
  let changedBodies = 0;
  for (const w of weaknesses) {
    if (writeBody(join(OUT, 'weaknesses', `${w.id}.json`), { generatedAt: index.generatedAt, ...w })) changedBodies++;
  }
  console.log(`  ✓ ${weaknesses.length} weaknesses · ${proofs.length} parent proofs · ${index.views.length} views · ${changedBodies} bodies written`);
  console.log(`  → ${relative(ROOT, OUT)}/\n`);
}

const invoked = process.argv[1] && pathToFileURL(process.argv[1]).href === pathToFileURL(fileURLToPath(import.meta.url)).href;
if (invoked) main().catch((e) => { console.error(`vulnology build failed: ${e.message}`); process.exit(1); });
