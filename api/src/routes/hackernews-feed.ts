import type { Context } from 'hono';
import type { Env } from '../env';
import { logError } from '../lib/logger';
import { routeCacheGet, routeCachePut, cachedJson } from '../lib/route-cache';

/**
 * Hacker News cybersec firehose — keyless live source for the social
 * firehose tab and CyberPulse ingestion.
 *
 * Data comes from the public Algolia HN index (`search_by_date`, no key,
 * Workers-reachable). Three bounded keyword queries run newest-first over a
 * 7-day window; results are deduped by story id, capped, and cached 30 min
 * in the Cache API (per-colo, free) so both the HTTP handler and the hourly
 * CyberPulse pass share one warmed payload instead of re-querying.
 *
 * A 200 with no real items is NOT success (feed-onboarding rule): malformed
 * hits are dropped by the parser and a query only counts `ok` when it
 * yielded items. Any query failure degrades to a warning, never a throw.
 */

const ALGOLIA = 'https://hn.algolia.com/api/v1/search_by_date';
const CACHE_KEY = 'hackernews-feed:v1';
const CACHE_TTL = 30 * 60;
const TIMEOUT_MS = 8_000;
const MAX_ITEMS = 120;
const MAX_TEXT_LEN = 400;
const WINDOW_DAYS = 7;

const QUERIES = ['ransomware', 'data breach', 'vulnerability'] as const;

export interface HackerNewsFeedItem {
  /** HN story objectID. */
  id: string;
  title: string;
  /** Canonical HN discussion URL (always present). */
  hn_link: string;
  /** External article URL when the story is a link post. */
  url: string | null;
  pub_date: string;
  /** Story text snippet (Ask HN / Show HN bodies), stripped + truncated. */
  text: string;
  author: string;
  points: number;
  num_comments: number;
  /** Which discovery query surfaced this story. */
  query: string;
}

export interface HackerNewsFeedResponse {
  generated_at: string;
  queries: { q: string; ok: boolean; count: number }[];
  items: HackerNewsFeedItem[];
  warnings: string[];
}

function stripHtml(s: string): string {
  return s
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<[^>]+>/g, '')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#x27;|&#39;/g, "'")
    .replace(/\s+/g, ' ')
    .trim();
}

/** Map Algolia hits into feed items. Pure — exported for tests. */
export function algoliaHitsToItems(
  json: unknown,
  query: string,
  nowSec = Math.floor(Date.now() / 1000)
): HackerNewsFeedItem[] {
  const hits = (json as { hits?: unknown[] } | null)?.hits;
  if (!Array.isArray(hits)) return [];
  const cutoff = nowSec - WINDOW_DAYS * 86_400;
  const items: HackerNewsFeedItem[] = [];
  for (const hit of hits) {
    if (!hit || typeof hit !== 'object') continue;
    const h = hit as Record<string, unknown>;
    const id = String(h.objectID ?? '');
    const title = String(h.title ?? '').trim();
    const createdI = Number(h.created_at_i);
    if (!id || !title || !Number.isFinite(createdI) || createdI <= 0) continue;
    if (createdI < cutoff || createdI > nowSec + 86_400) continue;
    items.push({
      id,
      title: title.slice(0, 240),
      hn_link: `https://news.ycombinator.com/item?id=${id}`,
      url: typeof h.url === 'string' && h.url ? h.url : null,
      pub_date: new Date(createdI * 1000).toISOString(),
      text: stripHtml(String(h.story_text ?? '')).slice(0, MAX_TEXT_LEN),
      author: String(h.author ?? ''),
      points: Number.isFinite(Number(h.points)) ? Number(h.points) : 0,
      num_comments: Number.isFinite(Number(h.num_comments)) ? Number(h.num_comments) : 0,
      query,
    });
  }
  return items;
}

async function fetchQuery(q: string): Promise<{ ok: boolean; items: HackerNewsFeedItem[] }> {
  const after = Math.floor(Date.now() / 1000) - WINDOW_DAYS * 86_400;
  const url = `${ALGOLIA}?query=${encodeURIComponent(q)}&tags=story&hitsPerPage=40&numericFilters=created_at_i%3E${after}`;
  try {
    const r = await fetch(url, {
      headers: { accept: 'application/json', 'user-agent': 'pranithjain-dfir/1.0' },
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (!r.ok) return { ok: false, items: [] };
    const items = algoliaHitsToItems(await r.json(), q);
    return { ok: items.length > 0, items };
  } catch (e) {
    logError(`hackernews algolia query "${q}" failed`, e);
    return { ok: false, items: [] };
  }
}

/** Fetch the HN cybersec feed (Cache-API backed). Never throws. */
export async function fetchHackerNewsFeed(): Promise<HackerNewsFeedResponse> {
  const cached = await routeCacheGet<HackerNewsFeedResponse>(CACHE_KEY);
  if (cached && Array.isArray(cached.items) && cached.items.length > 0) return cached;

  const queries: HackerNewsFeedResponse['queries'] = [];
  const warnings: string[] = [];
  const all: HackerNewsFeedItem[] = [];
  for (const q of QUERIES) {
    const r = await fetchQuery(q);
    queries.push({ q, ok: r.ok, count: r.items.length });
    if (!r.ok) warnings.push(`no Hacker News stories for "${q}" (last ${WINDOW_DAYS}d)`);
    all.push(...r.items);
  }

  const seen = new Set<string>();
  const items = all
    .sort((a, b) => b.pub_date.localeCompare(a.pub_date))
    .filter((i) => (seen.has(i.id) ? false : (seen.add(i.id), true)))
    .slice(0, MAX_ITEMS);

  const feed: HackerNewsFeedResponse = {
    generated_at: new Date().toISOString(),
    queries,
    items,
    warnings,
  };
  if (items.length > 0) await routeCachePut(CACHE_KEY, feed, CACHE_TTL);
  return feed;
}

export const HACKERNEWS_FEED_CACHE_KEY = 'https://hackernews-feed-cache.internal/v1';

export async function hackerNewsFeedHandler(c: Context<{ Bindings: Env }>): Promise<Response> {
  return cachedJson(c, 'hackernews-feed:resp:v1', CACHE_TTL, fetchHackerNewsFeed);
}
