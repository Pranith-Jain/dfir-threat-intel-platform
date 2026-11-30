# 2026-11-30 — One page for all three globe surfaces

## Context

Three separate surfaces covered overlapping ground:

| Surface                | Strength                                                                                                             | Weakness                                                                           |
| ---------------------- | -------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| Global Pulse           | Live event plane (~31 feeds, 36 layers, WS-backed 120s build), severity signal rail, 3D/2D, arcs, export             | Noisy un-corroborated feed; no patch layer                                         |
| Global Hack Map        | Honest evidence statuses, victim dossier, "Patch now" `who`/`fix`, "Am I affected?" stack, daily brief, "For agents" | Committed snapshot (~2d old); no layer controls                                    |
| CyberView (5 surfaces) | Curated 7-day events, 1,233-event archive, patch workbench with CISA deadlines/EPSS, trends, tabletop                | Upstream relicensed **proprietary** 2026-11-22; prose mirrors must not be expanded |

REA captured all three live pages on 2026-11-30 (evidence IDs `ev_ac517c…` GHM,
`ev_792290…` CyberView, `ev_e3a2e4…` Pulse). GHM already consumes
`/api/v1/global-pulse`, so a single live event bus exists — no new upstream path.

## Options considered

**A.** Add a fourth "unified" page alongside the three legacy pages. Rejected: the user
explicitly wants one page and no legacy pages.

**B.** Replace the three routes with redirects, dropping the features that have no globe
equivalent (CyberView's vulnerabilities workbench, archive, trends and tabletop). Rejected:
"copy them and implement in new page" — every feature must keep working.

**C (chosen, then tightened).** One page, `/threatintel/globe`. The initial build kept
four modules; feedback removed the module tabs entirely. The page is now a single globe
with one signal rail, one triage feed and one detail popup. Global Pulse, Global Hack Map
and CyberView survive only as _data sources_, never as separate UI surfaces. Legacy URLs
redirect to `/threatintel/globe` with no module/view parameters.

The click path is the product: a globe point carries a stable `id`, and
`buildUnifiedDetail()` joins it to GHM breach victims, ThreatCluster/Pulse ransomware
claims, VulnTracker trending CVEs, OffSeq escalations, GHM patch guidance and contextual
CyberView events. The popup groups these into Breach / Ransomware / Exploited CVE /
Trending / Patch now / Context with source links and freshness. All content is structured
metadata plus deep links; no upstream prose is read.

Freshness: CyberView now comes from the upstream GitHub `data` branch via the existing
compliant `sync-cyberview.mjs` (the new `cyberview.tools/robots.txt` disallows `/data/`
crawling, so its static bundle is deliberately not scraped). The refreshed mirror carried
869 dated 2026-11-30 events and 62 KEV records. OffSeq, ThreatCluster and cve.now are
daily/30-minute mirrors; GHM's stamp means "data last changed", not "last sync".

## Implementation notes

- `src/pages/threatintel/UnifiedGlobe.tsx` — module shell + query-param state.
- `src/pages/threatintel/UnifiedGlobeView.tsx` — the merged view: one event shape from all
  three sources, cross-surface corroboration, signal rail, patch dock, day strip, local
  "Am I affected?", AI brief, per-row analysis, CSV export, keyboard shortcuts.
- The three original components are **embedded wholesale**, not reimplemented: `<GlobalPulse />`,
  `<GlobalHackMap bare />`, `<CyberView* bare />`. `bare` suppresses only the outer page
  chrome/duplicate nav; all workbench features, filters, exports and modals stay intact.
- `CyberViewNav({bare})` retargets its links to `/threatintel/globe?module=cyberview&view=…`.
- Legacy route components in `App.tsx` are `<Navigate>` aliases; `pages-index.ts` marks them
  as shortcuts; hub/nav registries expose only the unified page; the seven old prerender
  entries were removed (the unified page fetches live data and is not prerendered).

## Licence boundary (load-bearing)

GHM has no blanket reuse permission; CyberView is proprietary since 2026-11-22. The merged
adapter reads **factual metadata + deep links only** — it never touches upstream
`summary`/`plain`/`exec`/`action` prose, vendors no upstream code/CSS/images, and assembles
its own short detail lines. The embedded CyberView modules keep showing the already-committed
factual mirrors with source links, as they did before; do not grow the frozen `source/`
snapshot or add new GHM `/api/` routes.

## Consequences

- One real page; seven legacy paths redirect to the correct module/view.
- `check:counts` route total 331 → 332 (the new canonical route).
- `src/lib/unified-globe.ts` + 6 vitest tests; no new Worker bindings, cron triggers or API routes.

## Future work

- Optionally fold the CyberView workbench's patch deadlines/CSV export into the unified
  patch dock once usage shows the embedded module is sufficient.
