/**
 * Keyless live Reddit source for the social firehose + CyberPulse.
 *
 * Reddit blocks Cloudflare Workers (and shared GitHub runner IPs) at the
 * network level — direct `reddit.com/.rss` and `/new.json` return 403/429 from
 * datacenter egress. Arctic Shift (https://arctic-shift.photon-reddit.com)
 * is a public, keyless archive API that mirrors subreddit posts within minutes
 * and is reachable from Workers. We use it as the live path and keep the
 * GitHub-Action-published `reddit-feed-data` branch as a fallback.
 *
 * Design rules (docs/loops/feed-onboarding.md):
 *  - never assert success on a 200 — normalize real titles/dates/links and
 *    drop empty/malformed rows;
 *  - cap items and time-box each fetch; bounded subrequests (the hourly cron
 *    shares the free-plan 50-subrequest budget);
 *  - degrade gracefully — any failed sub is skipped, not surfaced as an error;
 *  - Cache API only (per-colo, free); KV is the cross-colo durable layer and
 *    is deliberately NOT used for this always-refreshing upstream payload.
 */

import { routeCacheGet, routeCachePut } from './route-cache';
import { logError } from './logger';

const ARCTIC_SHIFT = 'https://arctic-shift.photon-reddit.com/api/posts/search';
const CACHE_KEY = 'reddit-live:v1';
const CACHE_TTL = 30 * 60;
const TIMEOUT_MS = 8_000;
const CONCURRENCY = 2;
const MAX_ITEMS = 200;
const MAX_POST_AGE_DAYS = 7;
const MAX_TEXT_LEN = 400;
const MAX_TITLE_LEN = 240;
const MAX_PER_SUB = 25; // small pages keep the archive responsive (it 422s on heavy queries)
const RETRY_DELAY_MS = 1_200;

/** Arctic Shift search URL. The `after` window is load-bearing: unbounded
 *  searches on large subs time out server-side (422 "Timeout. Maybe slow
 *  down a bit"), while a 7-day window answers in ~1-3s. */
export function arcticShiftSearchUrl(spec: { name: string }, limit: number, afterSec: number): string {
  return `${ARCTIC_SHIFT}?subreddit=${encodeURIComponent(spec.name)}&limit=${limit}&sort=desc&after=${afterSec}&over_18=false`;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export interface RedditLiveItem {
  sub: string;
  sub_label: string;
  sub_topic: string;
  sub_blurb: string;
  title: string;
  link: string;
  pub_date: string;
  text: string;
  author: string;
  /** Engagement signals (absent on older branch-published snapshots). */
  score?: number;
  num_comments?: number;
}

interface SubSpec {
  name: string;
  label: string;
  topic: string;
  blurb: string;
}

/**
 * Bounded, high-signal subset of the 16-sub GitHub feed. Kept small because
 * this path runs inside the cron's subrequest budget; the Action still fetches
 * the full list for the branch fallback.
 */
export const LIVE_SUBS: SubSpec[] = [
  { name: 'cybersecurity', label: 'r/cybersecurity', topic: 'news', blurb: 'General cybersec news + career' },
  {
    name: 'netsec',
    label: 'r/netsec',
    topic: 'research',
    blurb: 'Practical netsec — research, advisories, deep-dives',
  },
  { name: 'blueteamsec', label: 'r/blueteamsec', topic: 'blue-team', blurb: 'Defensive security — DFIR, hunting, IR' },
  { name: 'Malware', label: 'r/Malware', topic: 'malware', blurb: 'Malware analysis + reverse engineering' },
  { name: 'threatintel', label: 'r/threatintel', topic: 'research', blurb: 'CTI — actors, campaigns, IOCs' },
  { name: 'OSINT', label: 'r/OSINT', topic: 'osint', blurb: 'Open-source intelligence tradecraft' },
  {
    name: 'computerforensics',
    label: 'r/computerforensics',
    topic: 'blue-team',
    blurb: 'Digital forensics — disk, memory, mobile, cloud',
  },
  { name: 'AskNetsec', label: 'r/AskNetsec', topic: 'help', blurb: 'Q&A — practical netsec problems' },
];

/** Decode the archive's raw post objects into the shared Reddit feed shape. */
export function arcticShiftToItems(json: unknown, spec: SubSpec): RedditLiveItem[] {
  const rows = (json as { data?: unknown[] } | null)?.data;
  if (!Array.isArray(rows)) return [];
  const cutoff = Date.now() - MAX_POST_AGE_DAYS * 86_400_000;
  const items: RedditLiveItem[] = [];
  for (const row of rows) {
    if (!row || typeof row !== 'object') continue;
    const d = row as Record<string, unknown>;
    const title = String(d.title ?? '').trim();
    const permalink = String(d.permalink ?? '');
    if (!title || !permalink) continue;
    const created = Number(d.created_utc);
    if (!Number.isFinite(created) || created <= 0) continue;
    const ts = created * 1000;
    if (ts < cutoff || ts > Date.now() + 86_400_000) continue;
    // Hygiene: stickied megathreads + NSFW posts pollute a CTI firehose.
    if (d.stickied === true || d.over_18 === true) continue;
    const text = String(d.selftext ?? '')
      .replace(/<[^>]+>/g, '')
      .trim();
    const score = Number(d.score);
    const numComments = Number(d.num_comments);
    items.push({
      sub: spec.name,
      sub_label: spec.label,
      sub_topic: spec.topic,
      sub_blurb: spec.blurb,
      title: title.slice(0, MAX_TITLE_LEN),
      link: `https://www.reddit.com${permalink}`,
      pub_date: new Date(ts).toISOString(),
      text: text.slice(0, MAX_TEXT_LEN),
      author: String(d.author ?? '').replace(/^\/u\//, ''),
      ...(Number.isFinite(score) ? { score } : {}),
      ...(Number.isFinite(numComments) ? { num_comments: numComments } : {}),
    });
  }
  return items;
}

async function fetchSub(spec: SubSpec): Promise<{ ok: boolean; items: RedditLiveItem[] }> {
  const afterSec = Math.floor(Date.now() / 1000) - MAX_POST_AGE_DAYS * 86_400;
  // Two attempts: the archive intermittently 422s under load ("Timeout. Maybe
  // slow down a bit"); a short pause + retry lands most subs. Bounded inside
  // the cron subrequest budget (8 subs x 2).
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const r = await fetch(arcticShiftSearchUrl(spec, MAX_PER_SUB, afterSec), {
        headers: { accept: 'application/json', 'user-agent': 'pranithjain-dfir/1.0' },
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
      if (r.ok) {
        const items = arcticShiftToItems(await r.json(), spec);
        // A 200 with an empty/partial shell is NOT success (feed-onboarding rule).
        if (items.length > 0) return { ok: true, items };
      }
    } catch (e) {
      logError(`arctic shift fetch for r/${spec.name} failed (attempt ${attempt + 1})`, e);
    }
    if (attempt === 0) await sleep(RETRY_DELAY_MS);
  }
  return { ok: false, items: [] };
}

/**
 * Fetch the live Reddit feed. Returns null when no sub yielded real items so
 * the caller can fall back to the GitHub-published branch/ASSETS snapshot.
 */
export async function fetchRedditLive(): Promise<{
  generated_at: string;
  subs: { name: string; label: string; topic: string; ok: boolean; count: number }[];
  items: RedditLiveItem[];
  warnings: string[];
} | null> {
  const cached = await routeCacheGet<{
    generated_at: string;
    subs: { name: string; label: string; topic: string; ok: boolean; count: number }[];
    items: RedditLiveItem[];
    warnings: string[];
  }>(CACHE_KEY);
  if (cached && Array.isArray(cached.items) && cached.items.length > 0) return cached;

  const subs: { name: string; label: string; topic: string; ok: boolean; count: number }[] = [];
  const warnings: string[] = [];
  const all: RedditLiveItem[] = [];
  const queue = [...LIVE_SUBS];
  async function worker() {
    while (queue.length > 0) {
      const spec = queue.shift();
      if (!spec) return;
      const r = await fetchSub(spec);
      subs.push({ name: spec.name, label: spec.label, topic: spec.topic, ok: r.ok, count: r.items.length });
      if (!r.ok) warnings.push(`could not fetch r/${spec.name} (live archive)`);
      all.push(...r.items);
    }
  }
  await Promise.all(Array.from({ length: CONCURRENCY }, worker));
  if (all.length === 0) return null;

  // Dedupe by permalink, cap, newest-first.
  const seen = new Set<string>();
  const items = all
    .sort((a, b) => b.pub_date.localeCompare(a.pub_date))
    .filter((i) => (seen.has(i.link) ? false : (seen.add(i.link), true)))
    .slice(0, MAX_ITEMS);
  const feed = {
    generated_at: new Date().toISOString(),
    subs: subs.sort((a, b) => a.label.localeCompare(b.label)),
    items,
    warnings,
  };
  await routeCachePut(CACHE_KEY, feed, CACHE_TTL);
  return feed;
}

// ─── On-demand search (MCP tools) ──────────────────────────────────────────
// Same archive, query-shaped: `title=` keyword search (optionally scoped to a
// subreddit) or a single-subreddit listing. The 7-day `after` window keeps
// the archive responsive, exactly as in the feed path.

async function searchArchive(params: URLSearchParams, spec: SubSpec): Promise<RedditLiveItem[]> {
  const url = `${ARCTIC_SHIFT}?${params.toString()}`;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const r = await fetch(url, {
        headers: { accept: 'application/json', 'user-agent': 'pranithjain-dfir/1.0' },
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
      if (r.ok) {
        const items = arcticShiftToItems(await r.json(), spec);
        if (items.length > 0) return items;
      }
    } catch (e) {
      logError('arctic shift search failed', e);
    }
    if (attempt === 0) await sleep(RETRY_DELAY_MS);
  }
  return [];
}

/** Keyword-search public Reddit posts (title match), newest first. */
export async function searchRedditLive(
  query: string,
  opts: { subreddit?: string; limit?: number } = {}
): Promise<RedditLiveItem[]> {
  const afterSec = Math.floor(Date.now() / 1000) - MAX_POST_AGE_DAYS * 86_400;
  const params = new URLSearchParams({
    title: query,
    limit: String(Math.min(Math.max(opts.limit ?? 20, 1), 50)),
    sort: 'desc',
    after: String(afterSec),
    over_18: 'false',
  });
  const spec: SubSpec = opts.subreddit
    ? { name: opts.subreddit, label: `r/${opts.subreddit}`, topic: 'news', blurb: '' }
    : { name: '', label: 'Reddit (all)', topic: 'news', blurb: '' };
  if (opts.subreddit) params.set('subreddit', opts.subreddit);
  return searchArchive(params, spec);
}

/** Latest posts from one subreddit via the live archive. */
export async function fetchSubredditLive(name: string, limit = 25): Promise<RedditLiveItem[]> {
  const clean = name.replace(/^r\//i, '').trim();
  if (!clean) return [];
  const spec: SubSpec = { name: clean, label: `r/${clean}`, topic: 'news', blurb: '' };
  const afterSec = Math.floor(Date.now() / 1000) - MAX_POST_AGE_DAYS * 86_400;
  const params = new URLSearchParams({
    subreddit: clean,
    limit: String(Math.min(Math.max(limit, 1), 50)),
    sort: 'desc',
    after: String(afterSec),
    over_18: 'false',
  });
  return searchArchive(params, spec);
}
