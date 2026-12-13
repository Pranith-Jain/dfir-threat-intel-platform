import type { Context } from 'hono';
import type { Fetcher } from '@cloudflare/workers-types';
import type { Env } from '../env';
import { logError } from '../lib/logger';
import { fetchRedditLive } from '../lib/reddit-live';

/**
 * Cybersec Reddit firehose. Curated set of public subreddits.
 *
 * Reddit blocks Cloudflare Workers IP ranges at the network level, so the
 * Worker NEVER fetches Reddit directly. Since 2026-12 the primary path is a
 * keyless live archive API (Arctic Shift, api/src/lib/reddit-live.ts), which
 * is reachable from Workers and returns posts within minutes. The GitHub
 * Action cron (scripts/fetch-reddit-feed.mjs, every 30 min) remains as a
 * fallback: it publishes to the orphan `reddit-feed-data` branch, alongside
 * the deploy-bundled `public/data/reddit-feed.json` snapshot. The freshest
 * available source wins.
 *
 * Consumed by /threatintel/reddit and /threatintel/social/reddit.
 */

const REDDIT_FEED_ASSETS_PATH = '/data/reddit-feed.json';
const CACHE_TTL = 30 * 60;

type RedditTopic = 'news' | 'research' | 'red-team' | 'blue-team' | 'osint' | 'malware' | 'help' | 'scams';

export interface RedditFeedItem {
  sub: string;
  sub_label: string;
  sub_topic: RedditTopic;
  sub_blurb: string;
  title: string;
  link: string;
  /** ISO 8601 from Reddit's <updated> / <published>. */
  pub_date: string;
  /** Truncated post body. */
  text: string;
  /** Author handle (no /u/ prefix). */
  author: string;
  /** Engagement signals when the source provides them (live archive path). */
  score?: number;
  num_comments?: number;
}

export interface RedditFeedResponse {
  generated_at: string;
  subs: { name: string; label: string; topic: RedditTopic; ok: boolean; count: number }[];
  items: RedditFeedItem[];
  warnings: string[];
}

function emptyFeed(warning: string): RedditFeedResponse {
  return { generated_at: new Date().toISOString(), subs: [], items: [], warnings: [warning] };
}

/**
 * Orphan-branch raw fallback for the pure-data fetcher below. Reads the feed
 * from the ASSETS bundle (public/data/reddit-feed.json, committed by the GitHub
 * Action on every run); this is the backward-compat path for the older
 * orphan-branch publishing approach.
 *
 * MUST stay in lockstep with the repo name in `.github/workflows/reddit-feed.yml`
 * (which pushes this branch via `${GITHUB_REPOSITORY}`) — rename one without
 * the other and the feed 404s *silently*, because the primary ASSETS read fails
 * open to an empty feed rather than surfacing an error.
 */
const FEED_RAW_URL =
  'https://raw.githubusercontent.com/Pranith-Jain/dfir-threat-intel-platform/reddit-feed-data/reddit-feed.json';

function validFeed(data: unknown): data is RedditFeedResponse {
  const d = data as RedditFeedResponse;
  return !!d && Array.isArray(d.items) && Array.isArray(d.subs);
}

async function fromAssets(env?: { ASSETS: Fetcher }): Promise<RedditFeedResponse | null> {
  if (!env?.ASSETS) return null;
  try {
    const url = new URL('https://placeholder');
    url.pathname = REDDIT_FEED_ASSETS_PATH;
    const r = await env.ASSETS.fetch(new Request(url));
    if (r.ok) {
      const data = await r.json();
      if (validFeed(data)) return data;
    }
  } catch (_catchErr) {
    logError('fromAssets failed', _catchErr);
    /* ignore */
  }
  return null;
}

async function fromRawBranch(): Promise<RedditFeedResponse | null> {
  try {
    const r = await fetch(FEED_RAW_URL, {
      headers: { 'user-agent': 'pranithjain-dfir/1.0', accept: 'application/json' },
      cf: { cacheTtl: 300, cacheEverything: true },
      signal: AbortSignal.timeout(10_000),
    });
    if (r.ok) {
      const data = await r.json();
      if (validFeed(data)) return data;
    }
  } catch (_catchErr) {
    logError('fromRawBranch failed', _catchErr);
    /* ignore */
  }
  return null;
}

export async function fetchRedditFeed(env?: { ASSETS: Fetcher }): Promise<RedditFeedResponse> {
  // 1. Keyless live archive (Arctic Shift) — minutes-old posts, no GitHub
  //    Action dependency. Bounded to LIVE_SUBS and cached 30 min in Cache API.
  //    Never throws; returns null when every sub fails.
  let live: Awaited<ReturnType<typeof fetchRedditLive>> = null;
  try {
    live = await fetchRedditLive();
  } catch (e) {
    logError('fetchRedditLive failed — falling back to published feed', e);
  }
  const liveOkSubs = live?.subs.filter((s) => s.ok).length ?? 0;
  if (live && live.items.length > 0 && liveOkSubs >= 3) return live as RedditFeedResponse;

  // 2. Published fallback. The deploy-bundled ASSETS snapshot only updates on
  //    deploy; the reddit-feed-data branch is refreshed every 30 min by the
  //    GitHub Action. Serve whichever is fresher so a stalled Action/branch
  //    never leaves the feed stale after a deploy.
  const [assets, raw] = await Promise.all([fromAssets(env), fromRawBranch()]);
  const candidates = [assets, raw].filter((d): d is RedditFeedResponse => d !== null);
  if (candidates.length === 0) {
    if (live && live.items.length > 0) return live as RedditFeedResponse;
    return emptyFeed('reddit feed unavailable — live archive, ASSETS and raw.githubusercontent.com all failed');
  }
  candidates.sort((a, b) => Date.parse(b.generated_at || '') - Date.parse(a.generated_at || ''));
  const [freshest] = candidates;
  if (!freshest)
    return live && live.items.length > 0 ? (live as RedditFeedResponse) : emptyFeed('reddit feed unavailable');

  // 3. Weak live coverage (archive flaky day): merge the fresh live items over
  //    the last-good published snapshot instead of choosing one stale source.
  if (live && live.items.length > 0) {
    const seen = new Set<string>();
    const items = [...(live.items as RedditFeedResponse['items']), ...freshest.items]
      .sort((a, b) => b.pub_date.localeCompare(a.pub_date))
      .filter((i) => (seen.has(i.link) ? false : (seen.add(i.link), true)))
      .slice(0, 400);
    const liveSubNames = new Set(live.subs.map((s) => s.name));
    return {
      generated_at: live.generated_at,
      subs: [...(live.subs as RedditFeedResponse['subs']), ...freshest.subs.filter((s) => !liveSubNames.has(s.name))],
      items,
      warnings: [...(live.warnings ?? []), 'live coverage partial — merged with last published feed'],
    };
  }
  return freshest;
}

// v12: live Arctic Shift path (the v11 key held only GitHub-branch snapshots).
export const REDDIT_FEED_CACHE_KEY = 'https://reddit-feed-cache.internal/v12-live';

export async function redditFeedHandler(c: Context<{ Bindings: Env }>): Promise<Response> {
  const cache = (caches as unknown as { default: Cache }).default;
  const cacheKey = new Request(REDDIT_FEED_CACHE_KEY);
  const cached = await cache.match(cacheKey);
  if (cached) {
    // Stale-while-revalidate: serve immediately, refresh in background if
    // older than 80% of TTL. The feed is read from ASSETS (bundled JSON), so
    // a cold read is ~2s — SWR keeps it instant for every visitor.
    const cacheDate = cached.headers.get('date');
    const age = cacheDate ? (Date.now() - new Date(cacheDate).getTime()) / 1000 : 0;
    if (age > CACHE_TTL * 0.8) {
      c.executionCtx.waitUntil(
        (async () => {
          try {
            const body = await fetchRedditFeed(c.env as unknown as { ASSETS: Fetcher });
            if (body.items.length > 0) {
              const fresh = c.json(body, 200, {
                'Cache-Control': `public, max-age=${CACHE_TTL}, stale-while-revalidate=${CACHE_TTL * 4}`,
              });
              await cache.put(cacheKey, fresh);
            }
          } catch {
            /* non-fatal */
          }
        })()
      );
    }
    return new Response(cached.body, cached);
  }

  const body = await fetchRedditFeed(c.env as unknown as { ASSETS: Fetcher });
  const cacheable = body.items.length > 0;
  const response = c.json(body, 200, {
    'Cache-Control': cacheable ? `public, max-age=${CACHE_TTL}, stale-while-revalidate=${CACHE_TTL * 4}` : 'no-store',
  });
  if (cacheable) c.executionCtx.waitUntil(cache.put(cacheKey, response.clone()));
  return response;
}
