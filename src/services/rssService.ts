import { rssFeeds } from '../data/rssFeeds';
import { memoryCache } from '../infrastructure/cache/memory-cache';
import { errMessage } from '../lib/log';

export interface FeedItem {
  title: string;
  link: string;
  description: string;
  pubDate: string;
  source: string;
  category: string;
  guid?: string;
}

// Bing News search RSS wraps every item link in a click redirector —
// `http://www.bing.com/news/apiclick.aspx?...&url=<encoded target>`. Every
// view that renders a feed item should link straight to the publisher instead
// of routing readers through Bing's tracker. Exported because surfaces that
// parse feed XML themselves (e.g. /argus Feed view) can't reuse sanitizeUrl.
export function unwrapBingNewsLink(link: string): string {
  if (!link) return link;
  try {
    const u = new URL(link);
    if (!/(^|\.)bing\.com$/i.test(u.hostname)) return link;
    if (!u.pathname.endsWith('/apiclick.aspx')) return link;
    const target = u.searchParams.get('url');
    if (!target) return link;
    const decoded = new URL(target);
    return decoded.protocol === 'http:' || decoded.protocol === 'https:' ? decoded.toString() : link;
  } catch {
    return link;
  }
}

// Fetch multiple feeds in parallel

export interface AggregatedFeedItem {
  source: string; // hostname
  source_url: string;
  title: string;
  link: string;
  description?: string;
  pubDate: string;
  guid?: string;
}

export interface AggregatedFeedSourceStatus {
  url: string;
  ok: boolean;
  items: number;
  error?: string;
}

export interface AggregatedFeedResponse {
  generated_at: string;
  total_items: number;
  feeds_attempted: number;
  feeds_returned: number;
  items: AggregatedFeedItem[];
  /** Per-feed status. May be absent on older cached responses. */
  feeds?: AggregatedFeedSourceStatus[];
}

/**
 * Fetch many feeds via the server-side aggregator. Replaces N round-trips
 * to /feeds/proxy with a single round trip to /feeds/aggregate. The server
 * does the parallel fan-out, parses each feed, merges, sorts newest-first,
 * and returns the top `limit` items.
 *
 * 60-second client cache + 60-second edge cache. For the common feed-widget
 * use case this is much faster than `fetchFeedsProgressive` and uses far
 * fewer network requests.
 *
 * Returns:
 *   - null   only when zero feeds in the requested set are aggregator-
 *            eligible (local config issue - callers can treat as "no data
 *            to show" without alarming the user).
 *   - throws on HTTP / network / timeout errors with a descriptive message
 *            so the page-level error UI surfaces the real reason instead
 *            of a generic "Aggregator returned no data". Previously all
 *            three failure modes collapsed to null + a useless string.
 */
/** Max URLs per aggregator call. Cloudflare Workers cap each invocation
 *  at 50 subrequests, but each `fetch(redirect:'follow')` can use 2 (the
 *  redirect counts), and the per-URL cache layer adds overhead. With 30
 *  URLs per batch + redirects + cache writes we routinely overran the
 *  cap, producing "fetch_failed: Too many subrequests" for the tail of
 *  feeds. 15 leaves safe headroom: even if every URL redirects (30
 *  subrequests) we stay well under 50. The trade-off is more parallel
 *  Worker calls - each its own 50-req budget - which is exactly what
 *  we want for hard isolation. */
const AGGREGATOR_CHUNK_SIZE = 15;

async function fetchOneBatch(urls: string[], limit: number, perSource: number): Promise<AggregatedFeedResponse | null> {
  if (urls.length === 0) return null;
  const joined = urls.join(',');
  const url = `/api/v1/feeds/aggregate?urls=${encodeURIComponent(joined)}&limit=${limit}&perSource=${perSource}`;
  let res: Response;
  try {
    res = await fetch(url, { signal: AbortSignal.timeout(25000) });
  } catch (err) {
    const reason = errMessage(err, 'network error');
    if (reason.toLowerCase().includes('timed out') || reason.toLowerCase().includes('abort')) {
      throw new Error('feed aggregator timed out (25s) - upstream RSS sources are slow right now');
    }
    throw new Error(`feed aggregator unreachable: ${reason}`);
  }
  if (!res.ok) throw new Error(`feed aggregator returned ${res.status} ${res.statusText}`.trim());
  try {
    return (await res.json()) as AggregatedFeedResponse;
  } catch {
    throw new Error('feed aggregator returned a malformed response');
  }
}

/** 60s client cache - matches the doc comment above and the server's edge
 *  cache, so re-visits (and hard reloads via the persisted memory cache)
 *  paint instantly instead of re-running a 15-30 URL server fan-out. */
const AGG_CACHE_TTL = 60_000;

async function fetchAggregatedFeedUncached(
  urlList: string[],
  limit: number,
  perSource: number
): Promise<AggregatedFeedResponse | null> {
  // Single-batch path - keeps a request fast when the URL count is small.
  if (urlList.length <= AGGREGATOR_CHUNK_SIZE) {
    return fetchOneBatch(urlList, limit, perSource);
  }

  // Chunked path - split into N batches and run them in parallel. The
  // root cause this fixes: a single aggregator call with 53 URLs
  // exceeded the Cloudflare Worker 50-subrequest-per-invocation cap and
  // produced "fetch_failed: Too many subrequests" for the tail of feeds.
  // Splitting into 2-3 batches keeps each invocation well under the cap.
  const batches: string[][] = [];
  for (let i = 0; i < urlList.length; i += AGGREGATOR_CHUNK_SIZE) {
    batches.push(urlList.slice(i, i + AGGREGATOR_CHUNK_SIZE));
  }
  const perBatchLimit = Math.max(limit, Math.ceil(limit / batches.length) + 10);
  const results = await Promise.all(batches.map((b) => fetchOneBatch(b, perBatchLimit, perSource).catch(() => null)));

  const merged: AggregatedFeedResponse = {
    generated_at: new Date().toISOString(),
    total_items: 0,
    feeds_attempted: 0,
    feeds_returned: 0,
    items: [],
    feeds: [],
  };
  for (const r of results) {
    if (!r) continue;
    merged.feeds_attempted += r.feeds_attempted;
    merged.feeds_returned += r.feeds_returned;
    if (r.feeds && merged.feeds) merged.feeds.push(...r.feeds);
    merged.items.push(...r.items);
  }
  // Newest-first sort + cap to the requested limit. Items without
  // parseable dates fall to the bottom (consistent with the route).
  merged.items.sort((a, b) => {
    const da = Date.parse(a.pubDate) || 0;
    const db = Date.parse(b.pubDate) || 0;
    return db - da;
  });
  merged.items = merged.items.slice(0, limit);
  merged.total_items = merged.items.length;
  return merged;
}

export async function fetchAggregatedFeed(
  feedIds: string[],
  options: { limit?: number; perSource?: number } = {}
): Promise<AggregatedFeedResponse | null> {
  const feeds = rssFeeds.filter((f) => feedIds.includes(f.id));
  if (feeds.length === 0) return null;
  const urlList = feeds.map((f) => f.url).filter((u) => !u.startsWith('/')); // synthesised feeds aren't aggregator-eligible
  if (urlList.length === 0) return null;
  const limit = options.limit ?? 100;
  const perSource = options.perSource ?? 5;
  const key = `agg:${urlList.join('|')}:${limit}:${perSource}`;
  return memoryCache.dedup<AggregatedFeedResponse | null>(
    key,
    () => fetchAggregatedFeedUncached(urlList, limit, perSource),
    AGG_CACHE_TTL
  );
}

// Get all feeds

// Get single feed by ID

// Clear cache

// Get cache stats

// Filter and sort feed items

// Format relative time
export function formatRelativeTime(dateString: string): string {
  try {
    const date = new Date(dateString);
    if (isNaN(date.getTime())) return '';

    const now = new Date();
    const diff = now.getTime() - date.getTime();
    const minutes = Math.floor(diff / 60000);
    const hours = Math.floor(diff / 3600000);
    const days = Math.floor(diff / 86400000);

    if (minutes < 1) return 'Just now';
    if (minutes < 60) return `${minutes}m ago`;
    if (hours < 24) return `${hours}h ago`;
    if (days < 7) return `${days}d ago`;

    return date.toLocaleDateString();
  } catch {
    return '';
  }
}
