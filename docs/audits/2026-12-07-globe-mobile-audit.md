# Audit: /threatintel/globe (PANOPTICON Globe)

Date: 2026-12-07. Target: https://pranithjain.qzz.io/threatintel/globe
Evidence: headless Chrome captures at 1440x900 and 390x844, plus source review of
`src/pages/threatintel/UnifiedGlobeView.tsx`, `src/index.css`, `src/components/severity.ts`.

Register: **product** (`/threatintel/*`). The mobile target is a native-feel web
surface: map-first layout, bottom-sheet feed, 44px touch targets, safe-area aware
dock, and the repo's existing semantic tokens for colour.

## Audit health score

| #         | Dimension     | Score    | Key finding                                                                         |
| --------- | ------------- | -------- | ----------------------------------------------------------------------------------- |
| 1         | Accessibility | 1        | 13 icon-only controls use `title` but no `aria-label`; severity bars are mouse-only |
| 2         | Performance   | 2        | 700 globe points + 300 map markers with no WebGL fallback; no memo on handlers      |
| 3         | Theming       | 1        | Raw `#070b13`, `#0b101b`, `cyan-*`, and hex `severityColor()` bypass tokens         |
| 4         | Responsive    | 0        | Feed aside is `w-full` over the map; rail has `min-w-[420px]` on a 390px viewport   |
| 5         | Anti-patterns | 3        | Dense but intentional; no gradient text, glass cards or hero-metric template        |
| **Total** |               | **7/20** | **Poor: the phone experience is effectively a different, broken page**              |

## Findings

### P0

- **[P0] The globe is invisible on phones.** `UnifiedGlobeView.tsx:671` gives the
  feed `aside` `w-full` and an inner `h-full` opaque panel. At 390px it covers the
  entire map stage while the globe keeps rendering behind it.
  **Fix:** single responsive panel, side rail on desktop, bottom sheet on mobile.
- **[P0] Horizontal overflow in the top HUD.** The signal rail is
  `min-w-[420px]` (`:476`) inside a 390px viewport; the fourth cell and the `All`
  window button are clipped, and 13 icon buttons wrap to two rows (`:518`).
  **Fix:** compact summary strip below `lg`, horizontally scrollable tool strip,
  no minimum widths.

### P1

- **[P1] Icon buttons have no accessible name.** Every tool button from `:537`
  to `:579` names itself through `title` only. VoiceOver and TalkBack announce
  nothing useful. **Fix:** `aria-label` on each; `aria-pressed` where stateful
  (already present on some).
- **[P1] Raw colours ignore the token system.** `bg-[#070b13]`, `bg-[#0b101b]/95`,
  `text-cyan-500`, `hover:border-cyan-400`, `bg-cyan-500/60`, `text-rose-600`,
  `bg-amber-500/5` and the hex values returned by `severityColor()` all bypass
  `surface-*`, `text-muted`, `border-line-*`, `text-accent-text` and the
  `--color-severity-*` ramp documented in `DESIGN.md`.
  **Fix:** token utilities + a four-step severity-dot map. Severity geometry
  (bar widths, bar heights) stays inline because it is data, not colour.
- **[P1] The patch dock collides with the site's mobile tab bar.** The dock is
  `fixed bottom-0` (`:882`) while `AppShell` renders a 3.5rem `BottomNav` plus
  safe-area inset. **Fix:** dock becomes part of the desktop flex column; on
  phones the same four patch cards live in the feed sheet footer.

### P2

- **[P2] No WebGL fallback.** When WebGL context creation fails the globe shows
  "Globe Unavailable / Reload Page" (observed in the headless capture). A phone
  with a blocked or low-power GPU gets a dead end. **Fix:** probe WebGL once and
  default to the 2D SVG map when unavailable.
- **[P2] Touch targets are ~26px high.** `pill()` (`:119`) is `px-3 py-1.5`,
  roughly 26px tall. **Fix:** `h-11 min-w-11` on mobile, compact on desktop.
- **[P2] Frequency bars are clickable non-buttons** (`:486`). **Fix:** real
  `<button>` elements with `aria-pressed` (already present, element type changes).

## Positive findings

- Source-aware feed, dedup/corroboration and deep links are genuinely useful and
  the data layer is honest about staleness (`newest source event … ago`).
- Keyboard shortcuts, fullscreen, CSV export and opt-in AI analysis are already
  implemented; the work here is presentation and reachability, not features.
- Static mirrors are read via `env.ASSETS` and no upstream code or prose is
  vendored; keep that boundary intact.

## Fix sequence (approved)

1. Written audit (this file).
2. Map-first mobile shell: responsive HUD, scrollable tool strip, bottom-sheet
   feed, safe-area aware patch footer, WebGL-to-2D fallback.
3. Colours: semantic tokens for surfaces, borders, accent and severity.
4. Verify: fresh 1440x900 + 390x844 captures, `tsc`, focused tests.
5. Commit only these files on a branch; leave the pre-existing sync changes to
   `public/data/**` untouched.

## Resolved

`src/pages/threatintel/UnifiedGlobeView.tsx` now has a map-first phone shell:

- The HUD shows a one-line "Globe" title and a compact event/Feed pair below
  `lg`; the four-cell signal rail is desktop-only. All tools live in one
  horizontally scrollable strip with 44px targets and real `aria-label`s.
- The feed is one panel rendered as a side rail on desktop and a bottom sheet
  on phones. It is portalled to `<body>` on phones because AppShell's animated
  wrapper retains a transform and would otherwise anchor `fixed` to the page.
  The collapsed handle sits 3.5rem plus safe-area above the viewport bottom;
  the desktop patch dock's four cards move into the sheet footer on phones.
- Surface, border, accent and severity colours resolve through `surface-*`,
  `border-line-*`, `text-accent-text`, `text-severity-*` and the
  `--color-severity-*` ramp. Inline styles remain only for data geometry
  (meter widths and bar heights).
- WebGL is probed once; devices without it start on the 2D SVG map instead of
  the "Globe Unavailable" panel.

Verification (Playwright, 390x844 and 1440x900): zero horizontal overflow on
both, no mobile control under 44px, sheet toggles `aria-expanded` false to true
and moves from y=736 to y=147. `tsc`, ESLint, Prettier and 17 globe data tests
pass. Static captures live in the session temp directory, not the repo.

## Next pass (2026-12-07, second audit)

A live re-audit found the desktop globe blank: the feed aside was a relative
flex item, so with real data the stage grew to the feed's natural height
(11,604px for 120 rows) and the WebGL canvas was sized off-viewport. The deploys
were also blocked at the time by the 20k static-asset cap (fixed by sharding
dPhish bodies, PR #832), which is why the first pass looked unchanged live.

- Desktop feed is now absolutely positioned over the stage and both feed
  scrollers carry `min-h-0`, so content height can never inflate the stage.
  Measured after the fix: stage and canvas 1152x678 at 1440x900.
- Globe chrome matches the built-in pages: `CtiGlobe` container, loading,
  error and overlay panels use `surface-*` / `border-line-*` / `rounded-card`,
  tooltips use the channel variables, and `PulseMap` land, background and
  severity text resolve through `--color-surface-*`, `--color-line-*` and
  `--color-severity-*`. The categorical kind palette for markers and the
  WebGL point/arc colours stay as data colours (shared with `geo.ts`).
- The feed header shows per-surface freshness (Pulse stream, breach mirror,
  CyberView manifest) with a stale warning past 48h for the breach mirror, and
  same-day future timestamps from date-granular mirrors read "today" instead
  of "0s ago".
- The collapsed mobile sheet body is `inert`, so its controls leave the tab
  order while the sheet is closed. Phone point/arc/marker budgets drop to
  260/16/160 from the desktop 700/40/300.
