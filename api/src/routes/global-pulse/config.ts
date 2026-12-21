import type { FeedQueueMessage } from '../../lib/live-iocs-slices';
import { AI_LLM_SLICE_KEY } from '../ai-llm-intel';
import { CVE_DIGEST_CACHE_KEY } from '../cve-digest';
import { CVE_RECENT_CACHE_KEY } from '../cve-recent';
import { LIVE_IOCS_CACHE_KEY } from '../live-iocs';
import { RANSOMWARE_RECENT_CACHE_KEY } from '../ransomware-recent';
import { REDDIT_FEED_CACHE_KEY } from '../reddit-feed';
import { THREAT_MAP_CACHE_KEY } from '../threat-map';
import { X_FEED_CACHE_KEY } from '../x-feed';
import { upstashConfigured, upstashGet, upstashSet, type UpstashEnv } from '../../lib/upstash-cache';

/* ─── Global-pulse feed registry + queue warmer ─────────────────────────── */
// Each feed is warmed into `gp:warm:<key>` by the queue consumer — ONE feed per
// consumer invocation, so each gets its own 50-subrequest budget. The previous
// design fanned out to all ~15 feeds in a single cron invocation, which blew the
// Free-plan 50-subrequest cap ("Too many subrequests") and silently starved the
// rest of the hourly cron (telegram-archive, the briefing LLM, etc.). The read
// path stitches the per-feed keys back together (see the `warm` build below).
export const GP_FEEDS: ReadonlyArray<{ key: string; path: string }> = [
  { key: 'reddit', path: '/api/v1/reddit-feed' },
  { key: 'x', path: '/api/v1/x-feed' },
  { key: 'telegram', path: '/api/v1/telegram-feed' },
  { key: 'actor', path: '/api/v1/actor-timeline' },
  { key: 'iocc', path: '/api/v1/ioc-correlation' },
  { key: 'cve', path: '/api/v1/cve-recent?days=7' },
  { key: 'ransom', path: '/api/v1/ransomware-recent?days=7' },
  { key: 'cybercrime', path: '/api/v1/cyber-crime' },
  { key: 'writeups', path: '/api/v1/writeups' },
  { key: 'malware', path: '/api/v1/malware-samples' },
  { key: 'phishing', path: '/api/v1/phishing-urls' },
  { key: 'scam', path: '/api/v1/crypto-scam-feed' },
  { key: 'breach', path: '/api/v1/breach-disclosures' },
  { key: 'tm', path: '/api/v1/threat-map' },
  { key: 'ioc', path: '/api/v1/live-iocs' },
  { key: 'xclaims', path: '/api/v1/x-claims' },
  { key: 'stealer', path: '/api/v1/stealer-forum-intel' },
  { key: 'secretleaks', path: '/api/v1/secret-leaks' },
  { key: 'malpkg', path: '/api/v1/malicious-packages' },
  { key: 'exploit', path: '/api/v1/exploit-db?latest=1' },
  { key: 'ghsa', path: '/api/v1/github-security?ecosystem=npm' },
  { key: 'kev', path: '/api/v1/cisa-kev?days=30' },
  // 24h CVE digest — the 0-day surface (complete window + exploit flags).
  // Served from its own cron-warmed cache, so this slice is one cheap read.
  { key: 'cvedigest', path: '/api/v1/cve-digest' },
  { key: 'rss', path: '/api/v1/cyber-news' },
  { key: 'webamon', path: '/api/v1/webamon/campaign-intel' },
  { key: 'honeypot', path: '/api/v1/ai-honeypot-feed' },
  // Dedicated AI/LLM intel: campaigns, actors, write-ups, blog, and the trends
  // rollup. Separate from `honeypot` (raw observed telemetry) because this layer
  // is narrative — what is being attacked and how — not another IP list.
  { key: 'aillm', path: '/api/v1/ai-llm-intel' },
  { key: 'firms', path: '/api/v1/firms-fires' },
  { key: 'ukmto', path: '/api/v1/ukmto-incidents' },
  // AI-assisted cyberattacks from the replicated hackingincidents.ai ledger
  // (public/data/hi/). Evidence grade + country enrichment make these mappable.
  { key: 'hi', path: '/api/v1/hi/incidents?limit=120' },
  // Open-source offensive-AI harnesses seen in real operations.
  { key: 'oh', path: '/api/v1/oh/harnesses?table=evidence&limit=40' },
  // CVE evidence cards from the Kitploit public HTML/RSS mirror.
  { key: 'kp', path: '/api/v1/kp/exploits' },
];

// Per-feed warm-slice key. The canonical store is now the D1 `warm_slices`
// table (api/src/lib/warm-slices.ts); this KV key survives as the read/write
// fallback while the cutover ages out, and as the key the tests pin.
//
// Why the move: global-pulse is served from any colo, so the read path must see
// whatever the (single-colo) cron+consumer warmed. KV is global, but its free
// plan allows only 1,000 WRITES/day and the hourly warm fan-out (31 feeds plus
// each route's own L2 write) kept the account at ~99% of that quota, with
// several days over it. D1 is also global (single primary), has 100k rows
// written/day, and the batched read collapses 31 sequential KV gets into one
// query — so it is cheaper on both quotas AND on build latency.
export const gpWarmKey = (key: string): string => `gp:warm:${key}`;

// Per-feed per-route Cache-API key (the LIVE feed response the route serves,
// SWR-revalidated, with the route's own freshness TTL). The sync build reads
// these FIRST — one cheap `cache.match` per feed, no fan-out, no handler
// re-entry — so the map is populated from the same live responses the public
// endpoints serve, NOT just the hourly KV warm slices. Per-colo by nature, so
// the warm KV slice remains the cross-colo fallback when a given colo's route
// cache is cold.
//
// MUST stay in sync with each route's `cache.put` key. Bump on route cache-key
// version changes (the route's own `vN` suffix) or the live read silently
// misses and falls back to the warm slice (correct, just older data).
export const GP_FEED_CACHE_KEYS: Readonly<Record<string, string>> = {
  // Imported, not hardcoded: the reddit route bumped v11-raw → v12-live with
  // the Arctic Shift path and the hardcoded copy here silently missed.
  reddit: REDDIT_FEED_CACHE_KEY,
  // Imported: route is at v9-25pc; the hardcoded v7 copy silently missed.
  x: X_FEED_CACHE_KEY,
  telegram: 'https://telegram-feed-cache.internal/v13-telegram-me',
  actor: 'https://actor-timeline-cache.internal/v3-mti',
  iocc: 'https://ioc-correlation-cache.internal/v6-mti-hashes',
  cve: CVE_RECENT_CACHE_KEY,
  ransom: RANSOMWARE_RECENT_CACHE_KEY,
  cybercrime: 'https://cybercrime-cache.internal/v2-500',
  writeups: 'https://writeups-cache.internal/v22-simplified',
  malware: 'https://malware-samples-cache.internal/v3-500',
  phishing: 'https://phishing-urls-cache.internal/v11-500',
  scam: 'https://crypto-scam-feed-cache.internal/v1',
  breach: 'https://breach-cache.internal/v6-hibp-only',
  tm: THREAT_MAP_CACHE_KEY,
  // Imported, not hardcoded: this key is versioned by the live-iocs route and
  // was already stale once at v13 (the route had moved to v14) — see the
  // cvedigest comment for the same rationale.
  ioc: LIVE_IOCS_CACHE_KEY,
  xclaims: 'https://x-claims-cache.internal/v2',
  // Imported, not hardcoded like the rest: this key was created alongside the
  // digest route and an import can't drift out of sync with it.
  cvedigest: CVE_DIGEST_CACHE_KEY,
  stealer: 'https://stealer-forum-intel-cache.internal/v13-no-debug',
  secretleaks: 'https://secret-leaks-cache.internal/v5-noedgecache',
  malpkg: 'https://malicious-packages-cache.internal/v2?e=npm',
  honeypot: 'https://ai-honeypot-feed.internal/v2',
  // Imported, not hardcoded: this key belongs to the ai-llm-intel route and an
  // import cannot drift out of sync with it (same rationale as cvedigest).
  aillm: AI_LLM_SLICE_KEY,
  firms: 'https://global-pulse-cache.internal/firms-ukmto-v1',
  ukmto: 'https://global-pulse-cache.internal/firms-ukmto-v1',
};

// GP-warm enqueue-cycle marker — SEPARATE from the live-iocs enqueue marker
// (live-iocs.ts ENQUEUE_CYCLE_KEY). The live-iocs hit path refreshes ITS marker
// on visitor traffic (maybeEnqueueAllFeeds → markEnqueueCycle); sharing one
// marker meant a busy /api/v1/live-iocs could keep it fresh for 105 min and
// suppress the hourly `enqueueGpFeeds`, so `gp:warm:*` slices expired (150-min
// TTL) and every layer except reddit/x (enqueued unconditionally by the */30
// cron) went dark. gp feeds get their own gate so live-iocs traffic can never
// starve the map.
export const GP_ENQUEUE_CYCLE_KEY = 'gp:enqueue-cycle';
export const GP_ENQUEUE_CYCLE_TTL_SECONDS = 60 * 60;

/** True when the last gp-warm enqueue cycle is still fresh → the hourly gp enqueue can be skipped. */
export interface GpStateEnv extends UpstashEnv {
  KV_CACHE?: KVNamespace;
}

export async function shouldSkipGpEnqueue(env: GpStateEnv | undefined): Promise<boolean> {
  // External first when configured. The KV read stays as a legacy fallback so
  // a marker written before the switchover does not trigger a duplicate
  // enqueue on the first hour after deploy.
  if (upstashConfigured(env) && (await upstashGet(env, GP_ENQUEUE_CYCLE_KEY))) return true;
  try {
    return (await env?.KV_CACHE?.get(GP_ENQUEUE_CYCLE_KEY)) != null;
  } catch {
    return false;
  }
}

/** Record that a gp-warm enqueue completed so the next hourly cron skips its redundant re-enqueue. */
export async function markGpEnqueue(env: GpStateEnv | undefined): Promise<void> {
  const value = new Date().toISOString();
  if (upstashConfigured(env) && (await upstashSet(env, GP_ENQUEUE_CYCLE_KEY, value, GP_ENQUEUE_CYCLE_TTL_SECONDS)))
    return;
  try {
    await env?.KV_CACHE?.put(GP_ENQUEUE_CYCLE_KEY, value, { expirationTtl: GP_ENQUEUE_CYCLE_TTL_SECONDS });
  } catch {
    /* best-effort marker */
  }
}

// ALL feeds are warmed every hourly tick — not a rotating subset — so the page
// never has a feed dark waiting for its window to come around (a 7-per-hour
// rotation left ~2/3 of feeds stale for up to 3h). This is only affordable
// because each feed is its OWN consumer invocation (max_batch_size:1), so
// warming 31 feeds costs 31 cheap invocations, not one over-budget one. Warm
// slices now live in D1 (api/src/lib/warm-slices.ts), so the fan-out costs
// D1 rows, not the scarce KV write quota. GP_STAGGER_SECONDS just spaces the
// sends so a burst doesn't hammer a throttling upstream (t.me); the budget
// guarantee comes from max_batch_size:1, not the stagger.
const GP_STAGGER_SECONDS = 4;

/**
 * Enqueue every global-pulse feed for the queue consumer to warm — one message
 * per feed, each consumed in its own invocation. Cheap (queue sends only, no
 * fetches), so it is safe to call from the cron. `hour` is accepted for
 * call-site symmetry but no longer selects a window (all feeds warm each tick).
 */
export async function enqueueGpFeeds(queue: Queue<FeedQueueMessage>, _hour?: number): Promise<void> {
  await queue.sendBatch(
    GP_FEEDS.map((f, i) => ({
      body: { gp: { key: f.key, path: f.path } },
      delaySeconds: i * GP_STAGGER_SECONDS,
    }))
  );
}

/* ─── Cache keys (all warmed by hourly cron) ────────────────────────────── */

export const GLOBAL_PULSE_CACHE = 'https://global-pulse-cache.internal/v25-live';
export const CACHE_TTL = 120;
// Global KV key holding the last fully-built response (raw JSON string).
// The Cache-API entry above is per-colo, so a reader in a cold colo would
// otherwise re-run the whole multi-source build (risking the Free-plan
// subrequest cap → HTTP 503). KV is global, so any colo can serve the last
// successful build with one cheap read. Rewritten on every successful build.
export const GP_RESPONSE_KEY = 'gp:response:v3';
// TTL for the global KV fallback above. Must outlive the build cadence (hourly
// cron) so cold colos and the GlobalPulse Durable Object can still read the last
// successful build between builds. CACHE_TTL (300s) is only right for the
// per-colo Cache-API entry; reusing it here made the KV entry expire ~5 min after
// each build, leaving the WS live feed empty for ~55 min of every hour.
export const GP_RESPONSE_TTL = 3600;
// Long-lived copy of the last SUCCESSFUL full build (written only by the
// background build, which is the only path that populates the external-fetcher
// layers: c2_tracker, supply_chain_attacks, blocklist, briefing, cisa_advisory).
// On a cache miss the sync build can only see warm-KV slices + 3 direct feeds, so
// those background-only layers render as 0 during cold-cache windows. The handler
// serves this last-good response instead whenever it populates more layers than
// the partial sync build (stale-if-error), so a cold cache or a CPU-killed
// background build never blanks half the map for the whole TTL.
export const GP_LAST_GOOD_KEY = 'gp:last-good:v1';
export const GP_LAST_GOOD_TTL = 43200;
