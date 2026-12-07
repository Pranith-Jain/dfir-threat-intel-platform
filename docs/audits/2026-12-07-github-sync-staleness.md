# Audit: stale GitHub syncs / failing deploys

Date: 2026-12-07. Scope: every `*-sync.yml` workflow and its nightly Actions
runs on `Pranith-Jain/dfir-threat-intel-platform`.

## Summary

The site was serving stale data because **syncs committed fresh data but the
deploy that follows them could not complete**. 15+ scheduled workflows failed
on 2026-12-06/07. They are not 15 independent bugs:

| Failing step | Workflows | Root cause |
| --- | --- | --- |
| `Budget check` / `Deploy to Cloudflare Workers` | unified feed, threat-intel, AI security, daily briefs, generated artifacts, PCMedicalist, AXi68, ARTEX, CIG, OSINT toolbox, OffSeq, breach-watch | Workers Free plan 20,000 static-asset cap (error `10304`) |
| `Build feed JSON` | Reddit feed (2 runs) | Reddit 429 from shared runner IP; script correctly refuses to publish an empty feed |
| `Sync Webamon DTB` | Webamon DTB | Anonymous `api.github.com` 403 — 60 req/h shared-IP quota |

## Evidence

- `origin/main` tree: `public/` grew from **12,883 files (2026-11-30)** to
  **23,095 files (2026-12-07)** — almost entirely
  `public/data/threat-intel/dphish/indicators/` (300 → **10,703** files).
- `scripts/build-dphish.mjs:84` wrote one JSON file per STIX indicator. The
  dPhish TAXII feed grew from "tens of objects" to 10k+ in a week, so one sync
  silently broke every downstream deploy.
- Actions logs: `This deployment includes 23,941 static asset files, which
  exceeds the Workers Free limit of 20,000 ... [code: 10304]` (run
  `47667673305`, `47661833044`, `47732498739`). `check-budgets.mjs` fired the
  tripwire first (19,980) but nobody cleared the backlog.
- Open sync PRs: none — PR merging is healthy (`daily-automerge.yml` and
  `automerge-sync-pr.sh` worked). The staleness is entirely on the deploy side.

## Fixes in this change

1. **Shard dPhish bodies 64 ways.** `scripts/build-dphish.mjs` now writes
   `indicators/shard-NNN.json` maps (djb2 of lowercase slug % 64) instead of
   one file per indicator. The loader
   (`worker/lib/threat-intel-manifest.ts:getDphishIndicator`) resolves the
   shard, caches the whole bucket and looks the slug up in it; `tiCacheStats`
   reports `dphish.shards`. Both hash implementations are pinned by
   hard-coded parity tests.
2. **Migrated the committed data**: 10,703 per-slug files → 64 shard files.
   All 10,703 index slugs resolve from the migrated shards; fresh
   `sync + build` reproduces the same shape.
3. **Webamon sync authenticates** with the workflow's `GITHUB_TOKEN`
   (5,000 req/h instead of the shared 60/h) and reports a clear hint on 403/429.

Result: `public/` drops from ~23k to **12,456 files** — ~11k below the
tripwire. Every budget-check/deploy failure above is unblocked.

## Not fixed (external / deliberate)

- **Reddit** still rate-limits runner IPs. The script already honours
  `Retry-After`, rotates fetch order, has a mass-throttle abort and preserves
  last-good data; "Refusing to publish an empty feed" is correct. Do not
  weaken it to publish a truncated feed.
- **Push races**: the unified feed sync occasionally exhausts its 3 rebase
  retries when many workflows commit to `main` in the same window. Latest run
  pushed successfully; not a systemic blocker today.
- The dPhish `index.json` is still ~7 MB (full slim rows with descriptions).
  It is one file, so it does not affect the asset cap, but it is a client
  download-size concern for `/threatintel/feeds/dphish`.

## Verification

- `npx vitest run worker/lib/threat-intel-manifest.test.ts` — 135 passed.
- `cd api && npx vitest run test/routes/dphish.test.ts` — 3 passed.
- `node --test scripts/sync-dphish.test.mjs scripts/github-auth-guard.test.mjs` — 11 passed.
- `tsc -p tsconfig.json`, `tsc -p api/tsconfig.json`, `tsc -p api/tsconfig.worker.json` — clean.
- `node scripts/build-dphish.mjs` — 10,703 indicators → 64 shards, no legacy files.
