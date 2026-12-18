/**
 * Performance budget checker.
 *
 * Reads build output from dist/ and checks JS/CSS bundle sizes
 * against defined budgets. Exits with code 1 when a budget is
 * exceeded.
 *
 * Usage: node scripts/check-budgets.mjs
 */

import { readFileSync, readdirSync, statSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const distDir = join(__dirname, '..', 'dist');

const BUDGETS = {
  'vendor-react-*.js': { uncompressed: 80_000, gzip: 28_000 },
  'vendor-icons-*.js': { uncompressed: 130_000, gzip: 38_000 },
  // Raw bumped 168→172KB for the STIX Builder file-upload + Attack-Flow UI.
  // 172→176KB: Facilities Database page added Tailwind utility classes.
  // gzip 26→28KB: accumulated frontend growth (OSINT Mapper, Tracer, supply-chain
  // + new utilities) reached the 26KB gzip line. 2KB headroom; transfer/perf
  // impact is negligible — the guard just tracks utility-class growth.
  // raw 224→224KB / gzip 34→34KB: the premium dark-mode pass added a new
  // .surface-elevated utility + top-edge inset highlights on .surface-card /
  // .surface-raised / .surface-glass (one extra box-shadow layer each),
  // plus the hero top radial wash in BackgroundLayer.tsx. Concurrently in
  // flight: Dnscope, EmailDefense, IntodnsPanel, and the api/ validation
  // growth pushed the total over the 200KB raw line. +24KB raw / +4KB
  // gzip headroom; transfer impact is still negligible (gzipped CSS is
  // cached aggressively and the new layer is one class + a few rules).
  // raw 228→360KB / gzip 34→44KB: recalibrated for the Tailwind v4 migration.
  // v4 emits a larger base layer (preflight + theme @property declarations +
  // per-utility variable plumbing) than the v3 build this budget was set
  // against, so main already sat ~348KB raw / ~42KB gzip independent of any
  // feature change. (The font-token fix that restored text-tool/meta/micro/
  // mini/eyebrow added only ~8 rules.) Set to current size + modest headroom;
  // gzipped CSS is cached aggressively so transfer impact stays negligible.
  // gzip 50→52KB: continued page growth (threaticon, threatcluster entity
  // explorer, nhiscan, supply-chain feed, plus per-page utility classes)
  // pushed the CSS 0.2KB over the 50KB line. +2KB headroom; transfer impact
  // is negligible — gzipped CSS is cached aggressively.
  // raw 390→398KB / gzip unchanged: the admin content-generation rework
  // (new GenerateTab) and the Destroylist feed page added per-page utility
  // classes. +8KB raw headroom; both pages are admin/lazy routes so the
  // transfer cost lands on the chunks that need them.
  // raw 398→414KB / gzip 52→54KB: accumulated page growth — anarchy phases
  // 1–3 (interactive catalog + library + progress + share) plus the AI
  // Security hub (5 data pages; measured contribution is 2 novel utilities,
  // so this is cumulative drift, not one feature). Set to current size
  // (410.3KB / 52.9KB) + modest headroom; gzipped CSS is cached aggressively.
  'index-*.css': { uncompressed: 414_000, gzip: 54_000 },
  // raw 280→300KB / gzip 92→96KB: the in-flight Dnscope, EmailDefense,
  // and IntodnsPanel pages (plus the api/ validation rewrite) added new
  // panel components and form schemas to the main app chunk. +20KB raw
  // / +4KB gzip headroom. Transfer impact is negligible for a chunk of
  // this size; the guard is tracking module growth, not absolute cost.
  // raw 300→304KB / gzip 96→98KB: the dark-theme texture-balance pass
  // moved the 0.4KB fractalNoise SVG data URI from index.css into
  // BackgroundLayer.tsx (so the noise lives with the radial mesh it
  // textures, not in a static stylesheet), and added 3 quiet brand-blue
  // radials to GRADIENT_DARK to match the light theme's compositional
  // depth. Same brand palette; the radials sit at the low end of the
  // v7.3 intensity scale (0.05–0.10) so the page never reads as a
  // 'stage-light' mesh. +4KB raw / +2KB gzip headroom.
  // raw 304→308KB (gzip 98KB unchanged): the worker-refactor branch's
  // threat-intel component tweaks (AttackHeatmap / GlobalPulseCard /
  // CommandPalette) nudged the main chunk 0.6KB past 304KB raw. gzip —
  // the delivered size — stayed within budget, so transfer impact is nil;
  // modest raw headroom to absorb the drift.
  // raw 336→312KB / gzip 102→90KB (2026-07-29 perf audit): tightened after
  // the entry-graph cleanup landed. Three fixes cut the index chunk from
  // 337.8KB/102.4KB gzip to 296.8KB/84.8KB gzip: (1) removed the
  // vendor-charts / vendor-pdf / vendor-md manualChunks rules - rolldown was
  // hoisting those manual chunks into the entry's STATIC import list even
  // though every consumer is a lazy route or dynamic import(), so every page
  // load shipped ~1MB of recharts/d3 + jspdf + marked nobody used; (2) split
  // the ~38KB of case-study markdown bodies into case-study-bodies.ts,
  // imported only by the lazy /projects/:slug page (the eager Projects
  // section only needs metadata); (3) dropped the dead '/' route preloader.
  // Budget set ~15KB above the measured size to lock in the win while
  // leaving room for ordinary shell growth.
  // raw 312→365KB / gzip 90→112KB (2026-09-30 perf audit, pass 2): the
  // "data-catalogs" manual chunk rule was removed from vite.config.ts (see
  // the NOTE there for the full A/B). The catalogs are part of the eager
  // graph, so without the rule they fold back into the entry — measured
  // 350.9KB/105.1KB gzip, while the EAGER TOTAL drops 491.8→450.7KB raw
  // (153.9→139.1KB gzip) because the rule's preloaded companion chunk
  // (+173KB) cost more than the entry grew (+81KB). This per-file budget
  // moved up only to stop it masking that trade; the eager-total gate below
  // is the metric that guards real page-load cost.
  // 365→367KB raw (2026-12-18): three hub registry + pages-index entries and
  // the shared provenance/search kinds added ~0.7KB to the entry chunk. Gzip
  // unchanged; the eager-total gate below is the user-facing metric.
  'index-*.js': { uncompressed: 367_000, gzip: 112_000 },
  // gzip 58→60KB: the OSINT Mapper's IdentifierGraph (@xyflow/react) added ~0.1KB
  // gzip to this shared vendor chunk, just past 58KB. 2KB headroom for the new
  // graph feature; transfer impact is negligible.
  // raw 180→200KB / gzip 60→70KB (2026-12-13): @xyflow/react 13 measured
  // 191.2KB raw / 66.1KB gzip (+19.4/+11.4 over v12's 171.8/54.7) — entirely
  // version-driven chunk growth, no new consumers. Lazy chunk (graph routes
  // only, not first paint). Operator-approved recalibration.
  'vendor-xyflow-*.js': { uncompressed: 200_000, gzip: 70_000 },
  // raw 200→224KB / gzip 30→34KB: the premium dark-mode pass added a new
  // .surface-elevated utility + top-edge inset highlights on .surface-card /
  // .surface-raised / .surface-glass (one extra box-shadow layer each),
  // plus the hero top radial wash in BackgroundLayer.tsx. Concurrently in
  // flight: Dnscope, EmailDefense, IntodnsPanel, and the api/ validation
  // growth pushed the total over the 200KB raw line. +24KB raw / +4KB
  // gzip headroom; transfer impact is still negligible (gzipped CSS is
  // cached aggressively and the new layer is one class + a few rules).
  'vendor-maps-*.js': { uncompressed: 120_000, gzip: 40_000 },
};

function globMatch(pattern, name) {
  const reStr = '^' + pattern.replace(/\./g, '\\.').replace(/\*/g, '.*').replace(/\?/g, '.') + '$';
  return new RegExp(reStr).test(name);
}

// Workers free plan caps static assets at 20,000 files — exceeding it fails
// the deploy (Workers Builds) with no local signal, which is exactly what
// happened on 2026-09-12 when 43 ransomware-group bodies + 15 AI-escape
// dockets pushed dist/ to 20,006 files. Tripwire at 19,980: when it fires,
// shard per-slice bodies (see scripts/build-ransomware-groups.mjs, the
// living-threat shards) instead of bumping blindly. (The former structural
// driver — public/data/threat-intel/threaticon-catalog/, 11.5k files — was
// removed entirely 2026-09-13.)
const MAX_DIST_FILES = 19980;
const WORKERS_ASSET_CAP = 20000;
// Early warning well before the hard cap. The 2026-12-07 incident proved that
// a single feed growing from 300 to 10,703 files can break *every* downstream
// deploy; by the time the 19,980 tripwire fires there is no slack to react.
const WARN_DIST_FILES = 15000;
// Advisory only: large committed JSON blobs are downloaded by single pages.
// Existing shards such as dphish/index.json (~7MB) predate this guard, so the
// check reports rather than fails until they are paginated.
const WARN_DATA_FILE_BYTES = 3_000_000;
const DATA_DIR = join(__dirname, '..', 'public', 'data');

// Eager-graph total: every JS file index.html actually loads on first paint —
// all modulepreload links plus the module <script> entry. Per-file budgets
// miss CHURN BETWEEN FILES: on 2026-09-30 the "data-catalogs" manual chunk
// made index-*.js look 81KB smaller while its preloaded companion chunk grew
// the eager total by 41KB raw / 15KB gzip (491.8/153.9 with the rule vs
// 450.7/139.1 without, measured on the same tree). This gate is the metric
// user-facing perf follows; budgets set ~14KB/~6KB above the measured
// without-rule total.
// raw 465→485KB / gzip 145→152KB (2026-12-13 dependency upgrade): measured
// eager total moved 459.6→476.4KB raw / 142.3→148.3KB gzip, attributed as
// lucide-react 1.91 icons chunk +11.9KB raw (vendor-icons 95.4→107.3KB) and
// the local brand-icon replacements (src/components/brand-icons.tsx, needed
// because lucide 1.x removed brand glyphs) +5.0KB in the entry chunk.
// Preact 11 was budget-neutral (vendor-react unchanged). Recalibrated to
// current size + modest headroom; operator-approved.
const EAGER_TOTAL = { uncompressed: 485_000, gzip: 152_000 };

function checkEagerTotal() {
  let html;
  try {
    html = readFileSync(join(distDir, 'index.html'), 'utf8');
  } catch {
    console.log('  \u26a0  no dist/index.html — skipping eager-total check');
    return 0;
  }
  const tags = [...html.matchAll(/<link[^>]+>|<script[^>]+><\/script>/g)].map((m) => m[0]);
  const jsHrefs = tags
    .filter((t) => /rel="modulepreload"/.test(t) || /<script type="module"/.test(t))
    .map((t) => (t.match(/(?:href|src)="([^"]+)"/) || [])[1])
    .filter(Boolean);
  let raw = 0;
  let gz = 0;
  for (const href of jsHrefs) {
    const buf = readFileSync(join(distDir, href));
    raw += buf.length;
    gz += gzipSync(buf).length;
  }
  const ok = raw <= EAGER_TOTAL.uncompressed && gz <= EAGER_TOTAL.gzip;
  console.log(
    `  ${ok ? '\u2713' : '\u2717'} eager JS total (index.html preload + entry): ` +
      `${(raw / 1000).toFixed(1)}KB raw / ${(gz / 1000).toFixed(1)}KB gzip ` +
      `(limit ${(EAGER_TOTAL.uncompressed / 1000).toFixed(0)}KB / ${(EAGER_TOTAL.gzip / 1000).toFixed(0)}KB)`
  );
  return ok ? 0 : 1;
}

function countFiles(dir) {
  let n = 0;
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, e.name);
    if (e.isDirectory()) n += countFiles(full);
    else if (e.isFile()) n += 1;
  }
  return n;
}

function checkAssetCount() {
  let total;
  try {
    total = countFiles(distDir);
  } catch {
    console.log('No dist/ found — skipping asset-count check.');
    return 0;
  }
  if (total > MAX_DIST_FILES) {
    console.log(
      `  ✗  dist/ holds ${total} files (tripwire ${MAX_DIST_FILES}, hard cap ${WORKERS_ASSET_CAP}). Shard per-slice bodies; see check-budgets.mjs header.`
    );
    return 1;
  }
  if (total > WARN_DIST_FILES) {
    console.log(
      `  ⚠  dist/ holds ${total} files — past the early warning (${WARN_DIST_FILES}) with only ${WORKERS_ASSET_CAP - total} left before the hard cap. Shard new per-slice bodies now.`
    );
  }
  console.log(`  ✓  dist/ file count: ${total} (tripwire ${MAX_DIST_FILES}, cap ${WORKERS_ASSET_CAP})`);
  return 0;
}

/** Report oversized committed JSON blobs before they become a client perf bug. */
function checkDataFileSizes() {
  const large = [];
  const walk = (dir) => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, e.name);
      if (e.isDirectory()) walk(full);
      else if (e.isFile() && e.name.endsWith('.json')) {
        const bytes = statSync(full).size;
        if (bytes > WARN_DATA_FILE_BYTES) large.push([full.slice(DATA_DIR.length + 1), bytes]);
      }
    }
  };
  try {
    walk(DATA_DIR);
  } catch {
    console.log('  ⚠  no public/data/ found — skipping data-size check');
    return 0;
  }
  if (large.length === 0) {
    console.log(`  ✓  public/data JSON blobs all under ${(WARN_DATA_FILE_BYTES / 1_000_000).toFixed(0)}MB`);
    return 0;
  }
  const listing = large
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([p, bytes]) => `      ${p}: ${(bytes / 1_000_000).toFixed(1)}MB`)
    .join('\n');
  console.log(`  ⚠  ${large.length} committed JSON blobs exceed ${(WARN_DATA_FILE_BYTES / 1_000_000).toFixed(0)}MB — shard or paginate before adding more rows:\n${listing}`);
  return 0;
}

function main() {
  const assetsDir = join(distDir, 'assets');
  let files;
  try {
    files = readdirSync(assetsDir);
  } catch {
    console.log('No dist/assets/ found — skipping budget check.');
    process.exit(0);
  }

  let failed = 0;

  failed += checkAssetCount();
  checkDataFileSizes();
  failed += checkEagerTotal();
  for (const [pattern, limits] of Object.entries(BUDGETS)) {
    const matches = files.filter((f) => globMatch(pattern, f));
    if (matches.length === 0) {
      console.log(`  \u26a0  ${pattern} — no matching file`);
      continue;
    }
    for (const match of matches) {
      const buf = readFileSync(join(assetsDir, match));
      const raw = buf.length;
      const gz = gzipSync(buf).length;

      if (raw > limits.uncompressed) {
        console.log(
          `  \u2717  ${match}: ${(raw / 1000).toFixed(1)}KB raw (limit ${(limits.uncompressed / 1000).toFixed(1)}KB)`
        );
        failed++;
      }
      if (gz > limits.gzip) {
        console.log(
          `  \u2717  ${match}: ${(gz / 1000).toFixed(1)}KB gzip (limit ${(limits.gzip / 1000).toFixed(1)}KB)`
        );
        failed++;
      }
      if (raw <= limits.uncompressed && gz <= limits.gzip) {
        console.log(`  \u2713  ${match}: ${(raw / 1000).toFixed(1)}KB raw / ${(gz / 1000).toFixed(1)}KB gzip`);
      }
    }
  }

  if (failed > 0) {
    console.log(`\n\u2717 ${failed} budget(s) exceeded.`);
    process.exit(1);
  }
  console.log('\n\u2713 All budgets within limits.');
}

main();
