/**
 * Keyless public-Telegram reader via tg.i-c-a.su (TelegramApiServer +
 * TelegramRSS by xtrime). Serves any PUBLIC channel as JSON:
 *   GET https://tg.i-c-a.su/json/<handle>?limit=<1..100>
 *
 * Compliance with the upstream terms: results are cached 30 min in the
 * per-colo Cache API (the service asks for a caching backend proxy), the
 * per-call page size is capped at 50, and only public channels are ever
 * requested. Errors (invalid/private channel, upstream ban) degrade to an
 * empty result with a reason — never a throw. Media-only posts (empty text)
 * are dropped; permalinks point at the canonical t.me post.
 *
 * Used by the `tg_channel_posts` MCP tool (Worker registry + agent bridge).
 * Standalone in worker/lib so both runtimes can import it (api symlink below).
 */

const ICA_BASE = 'https://tg.i-c-a.su/json';
const CACHE_TTL = 30 * 60;
const TIMEOUT_MS = 10_000;
const MAX_TEXT_LEN = 800;

export interface TgIcaPost {
  channel: string;
  id: number;
  permalink: string;
  datetime: string;
  text: string;
  views: number | null;
}

export interface TgIcaChannelResult {
  handle: string;
  ok: boolean;
  source: 'tg.i-c-a.su';
  posts: TgIcaPost[];
  error?: string;
}

export function isValidIcaHandle(handle: string): boolean {
  return /^[A-Za-z0-9_]{5,32}$/.test(handle);
}

function decodeEntities(s: string): string {
  return s
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'");
}

function stripToText(html: string): string {
  return decodeEntities(html)
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<[^>]+>/g, '')
    .replace(/[ \t]+/g, ' ')
    .trim();
}

/** Map a tg.i-c-a.su channelMessages payload into posts. Pure — exported for tests. */
export function parseIcaJsonMessages(json: unknown, handle: string): TgIcaPost[] {
  const messages = (json as { messages?: unknown[] } | null)?.messages;
  if (!Array.isArray(messages)) return [];
  const posts: TgIcaPost[] = [];
  for (const m of messages) {
    if (!m || typeof m !== 'object') continue;
    const msg = m as Record<string, unknown>;
    const id = Number(msg.id);
    const date = Number(msg.date);
    if (!Number.isFinite(id) || !Number.isFinite(date) || date <= 0) continue;
    const text = stripToText(String(msg.message ?? ''));
    if (!text) continue; // media-only post — nothing to classify or quote
    const views = Number(msg.views);
    posts.push({
      channel: handle,
      id,
      permalink: `https://t.me/${handle}/${id}`,
      datetime: new Date(date * 1000).toISOString(),
      text: text.slice(0, MAX_TEXT_LEN),
      views: Number.isFinite(views) ? views : null,
    });
  }
  return posts;
}

function cacheReq(key: string): Request {
  return new Request(`https://tg-ica-cache.internal/v1/${encodeURIComponent(key)}`);
}

/** Fetch recent posts from one public Telegram channel (cached 30 min). */
export async function fetchTelegramChannelIca(handle: string, limit = 20): Promise<TgIcaChannelResult> {
  const clean = handle.trim().replace(/^@/, '');
  if (!isValidIcaHandle(clean)) {
    return { handle: clean, ok: false, source: 'tg.i-c-a.su', posts: [], error: 'invalid_handle' };
  }
  const cap = Math.min(Math.max(limit, 1), 50);
  const key = `${clean}:${cap}`;
  try {
    const hit = await (caches as unknown as { default: Cache }).default.match(cacheReq(key));
    if (hit) {
      const cached = (await hit.json()) as TgIcaChannelResult;
      if (cached && Array.isArray(cached.posts)) return cached;
    }
  } catch {
    /* cache unavailable — fetch live */
  }

  let result: TgIcaChannelResult;
  try {
    const r = await fetch(`${ICA_BASE}/${encodeURIComponent(clean)}?limit=${cap}`, {
      headers: { accept: 'application/json', 'user-agent': 'pranithjain-dfir/1.0' },
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (!r.ok) {
      result = { handle: clean, ok: false, source: 'tg.i-c-a.su', posts: [], error: `upstream_http_${r.status}` };
    } else {
      const posts = parseIcaJsonMessages(await r.json(), clean);
      result = {
        handle: clean,
        ok: posts.length > 0,
        source: 'tg.i-c-a.su',
        posts,
        ...(posts.length === 0 ? { error: 'no_text_posts_returned' } : {}),
      };
    }
  } catch (e) {
    result = {
      handle: clean,
      ok: false,
      source: 'tg.i-c-a.su',
      posts: [],
      error: e instanceof Error ? e.message : String(e),
    };
  }

  if (result.ok) {
    try {
      await (caches as unknown as { default: Cache }).default.put(
        cacheReq(key),
        new Response(JSON.stringify(result), {
          headers: { 'content-type': 'application/json', 'cache-control': `public, max-age=${CACHE_TTL}` },
        })
      );
    } catch {
      /* best-effort */
    }
  }
  return result;
}
