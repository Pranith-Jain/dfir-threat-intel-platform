import type { D1Database } from '@cloudflare/workers-types';
// Track the producers' canonical keys so a version bump can't silently strand
// these reads (previously hardcoded v8/v11 while producers wrote v9/v13 → IOC
// and ransomware-group watch alerts never fired on live indicators).
import { CVE_RECENT_CACHE_KEY } from '../routes/cve-recent';
import { LIVE_IOCS_CACHE_KEY } from '../routes/live-iocs';
import { RANSOMWARE_RECENT_CACHE_KEY } from '../routes/ransomware-recent';
import { pinnedFetch } from './ssrf-guard';

export type WatchType = 'ransomware-group' | 'cve-keyword' | 'actor' | 'ioc' | 'domain' | 'brand' | 'email' | 'keyword';

export interface Watch {
  id: string;
  label: string;
  type: WatchType;
  value: string;
  webhook: string;
  created_at: string;
  last_triggered: string | null;
}

export interface AlertEvent {
  watch_id: string;
  label: string;
  type: Watch['type'];
  value: string;
  matched_at: string;
  match: string;
  detail?: string;
}

async function ensureWatchTables(db: D1Database): Promise<void> {
  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS watches (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    webhook TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_triggered TEXT
  )`
    )
    .run();
  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS alert_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    watch_id TEXT NOT NULL,
    label TEXT NOT NULL,
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    matched_at TEXT NOT NULL,
    match TEXT NOT NULL,
    detail TEXT
  )`
    )
    .run();
  await db.prepare('CREATE INDEX IF NOT EXISTS idx_alert_logs_matched ON alert_logs(matched_at)').run();
}

export async function listWatches(db: D1Database): Promise<Watch[]> {
  await ensureWatchTables(db);
  const rows = await db.prepare('SELECT * FROM watches ORDER BY created_at DESC').all<Watch>();
  return rows.results ?? [];
}

export async function saveWatch(db: D1Database, watch: Watch): Promise<void> {
  await ensureWatchTables(db);
  await db
    .prepare(
      `INSERT OR REPLACE INTO watches (id, label, type, value, webhook, created_at, last_triggered)
    VALUES (?, ?, ?, ?, ?, ?, ?)`
    )
    .bind(watch.id, watch.label, watch.type, watch.value, watch.webhook, watch.created_at, watch.last_triggered)
    .run();
}

export async function deleteWatch(db: D1Database, id: string): Promise<void> {
  await ensureWatchTables(db);
  await db.prepare('DELETE FROM watches WHERE id = ?').bind(id).run();
}

export async function appendAlertLog(db: D1Database, event: AlertEvent): Promise<void> {
  await ensureWatchTables(db);
  await db
    .prepare(
      `INSERT INTO alert_logs (watch_id, label, type, value, matched_at, match, detail)
    VALUES (?, ?, ?, ?, ?, ?, ?)`
    )
    .bind(event.watch_id, event.label, event.type, event.value, event.matched_at, event.match, event.detail ?? null)
    .run();
}

export async function getAlertLog(db: D1Database, limit: number = 100): Promise<AlertEvent[]> {
  await ensureWatchTables(db);
  const rows = await db
    .prepare('SELECT * FROM alert_logs ORDER BY matched_at DESC LIMIT ?')
    .bind(limit)
    .all<AlertEvent>();
  return rows.results ?? [];
}

async function readCachedJson<T>(cacheKey: string): Promise<T | null> {
  try {
    const cache = caches.default;
    const cached = await cache.match(new Request(cacheKey));
    if (cached) return (await cached.json()) as T;
  } catch {
    /* cold */
  }
  return null;
}

export async function checkWatches(db: D1Database, now: string): Promise<AlertEvent[]> {
  const watches = await listWatches(db);
  if (watches.length === 0) return [];

  const alerts: AlertEvent[] = [];

  const needsTrigger = (w: Watch): boolean => {
    if (!w.last_triggered) return true;
    const elapsed = Date.parse(now) - Date.parse(w.last_triggered);
    return elapsed > 3600_000;
  };

  // Hoisted feed reads: one Cache-API lookup per feed per run (not per
  // watch), so a large watchlist stays inside the subrequest budget.
  const [ransom, cves, iocs, actors] = await Promise.all([
    readCachedJson<{ victims: Array<{ victim: string; group: string }> }>(RANSOMWARE_RECENT_CACHE_KEY),
    readCachedJson<{ cves: Array<{ id: string; description?: string }> }>(CVE_RECENT_CACHE_KEY),
    readCachedJson<{ items: Array<{ value: string; kind: string; source: string }> }>(LIVE_IOCS_CACHE_KEY),
    readCachedJson<{ groups: Array<{ display_name: string; slug: string; posts_in_window: number }> }>(
      'https://actor-timeline-cache.internal/v3-mti'
    ),
  ]);

  /** Host part of a URL value, else the lowercased value itself. */
  const hostOf = (v: string): string => {
    try {
      return new URL(v).hostname.toLowerCase();
    } catch {
      return v.toLowerCase();
    }
  };

  for (const watch of watches) {
    if (!needsTrigger(watch)) continue;
    if (!watch.webhook) continue;

    try {
      let matched = false;
      let matchText = '';
      let detail = '';

      if (watch.type === 'ransomware-group') {
        if (ransom) {
          const re = new RegExp(`\\b${escapeRegex(watch.value)}\\b`, 'i');
          const victim = (ransom.victims ?? []).find((v) => re.test(v.group));
          if (victim) {
            matched = true;
            matchText = `New victim: ${victim.victim}`;
            detail = `source:ransomware — group ${watch.value} claimed ${victim.victim}`;
          }
        }
      } else if (watch.type === 'cve-keyword') {
        if (cves) {
          const re = new RegExp(`\\b${escapeRegex(watch.value)}\\b`, 'i');
          const match = (cves.cves ?? []).find(
            (c) => c.id.toLowerCase().includes(watch.value.toLowerCase()) || re.test(c.description ?? '')
          );
          if (match) {
            matched = true;
            matchText = match.id;
            detail = `source:cve — ${match.description ? match.description.slice(0, 200) : match.id}`;
          }
        }
      } else if (watch.type === 'ioc') {
        if (iocs) {
          const match = (iocs.items ?? []).find((i) => i.value.toLowerCase() === watch.value.toLowerCase());
          if (match) {
            matched = true;
            matchText = match.value;
            detail = `source:ioc — ${match.kind} · ${match.source}`;
          }
        }
      } else if (watch.type === 'actor') {
        if (actors) {
          const re = new RegExp(`\\b${escapeRegex(watch.value)}\\b`, 'i');
          const match = (actors.groups ?? []).find((g) => re.test(g.display_name) || re.test(g.slug));
          if (match && match.posts_in_window > 0) {
            matched = true;
            matchText = match.display_name;
            detail = `source:actor — ${match.posts_in_window} recent post${match.posts_in_window === 1 ? '' : 's'}`;
          }
        }
      } else if (watch.type === 'domain' || watch.type === 'brand' || watch.type === 'email') {
        // Exposure monitors (Sinon-style): does YOUR name appear anywhere?
        // domain  = registrable domain or hostname; matches ransomware
        //           victim names (substring) + live-IOC values/hosts (exact).
        // brand   = company/product name; word-match on victim names only
        //           (a brand is not a host — no IOC matching).
        // email   = address; exact IOC match + domain-part victim match.
        const needle = watch.value.toLowerCase().trim();
        const emailDomain = watch.type === 'email' && needle.includes('@') ? needle.split('@')[1]! : null;
        const victimNeedle = emailDomain ?? needle;
        if (ransom && victimNeedle.length >= 2) {
          const victim =
            watch.type === 'brand'
              ? (ransom.victims ?? []).find((v) => new RegExp(`\\b${escapeRegex(victimNeedle)}\\b`, 'i').test(v.victim))
              : (ransom.victims ?? []).find((v) => victimMatchesDomain(victimNeedle, v.victim));
          if (victim) {
            matched = true;
            matchText = `Named as ransomware victim: ${victim.victim}`;
            detail = `source:ransomware — claimed by ${victim.group} [severity:critical]`;
          }
        }
        if (!matched && iocs && watch.type !== 'brand') {
          const iocNeedle = emailDomain ?? needle;
          const match = (iocs.items ?? []).find(
            (i) => i.value.toLowerCase() === iocNeedle || hostOf(i.value) === iocNeedle
          );
          if (match) {
            matched = true;
            matchText = match.value;
            detail = `source:ioc — ${match.kind} · ${match.source} [severity:high]`;
          }
        }
        if (!matched && watch.type === 'email' && !needle.includes('@')) {
          // Malformed email value — surface as a non-match, never throw.
          detail = '';
        }
      } else if (watch.type === 'keyword') {
        // Broad substring sweep across victim names, CVE text, actor names.
        // First hit wins; detail cites which feed matched.
        const needle = watch.value.toLowerCase().trim();
        if (needle.length >= 2) {
          const victim = (ransom?.victims ?? []).find((v) => v.victim.toLowerCase().includes(needle));
          const cve = victim
            ? undefined
            : (cves?.cves ?? []).find(
                (c) => c.id.toLowerCase().includes(needle) || (c.description ?? '').toLowerCase().includes(needle)
              );
          const actor =
            victim || cve
              ? undefined
              : (actors?.groups ?? []).find(
                  (g) => g.display_name.toLowerCase().includes(needle) || g.slug.includes(needle)
                );
          if (victim) {
            matched = true;
            matchText = `Ransomware victim mention: ${victim.victim}`;
            detail = `source:ransomware — claimed by ${victim.group}`;
          } else if (cve) {
            matched = true;
            matchText = cve.id;
            detail = `source:cve — ${(cve.description ?? '').slice(0, 200)}`;
          } else if (actor) {
            matched = true;
            matchText = actor.display_name;
            detail = `source:actor — ${actor.posts_in_window} recent posts`;
          }
        }
      }

      if (matched) {
        const event: AlertEvent = {
          watch_id: watch.id,
          label: watch.label,
          type: watch.type,
          value: watch.value,
          matched_at: now,
          match: matchText,
          detail,
        };
        alerts.push(event);
        watch.last_triggered = now;
        try {
          await pinnedFetch(watch.webhook, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
              text: `[Watch Alert] ${watch.label}\nType: ${watch.type}\nMatch: ${matchText}\n${detail ? `Detail: ${detail}` : ''}\nTime: ${now}`,
            }),
            signal: AbortSignal.timeout(5000),
          });
        } catch {
          /* webhook unreachable — alert still logged */
        }
      }
    } catch {
      /* per-watch error — continue */
    }
  }

  // Batch-persist via D1
  if (alerts.length > 0) {
    try {
      await ensureWatchTables(db);
      for (const w of watches) {
        await db
          .prepare(
            `INSERT OR REPLACE INTO watches (id, label, type, value, webhook, created_at, last_triggered)
          VALUES (?, ?, ?, ?, ?, ?, ?)`
          )
          .bind(w.id, w.label, w.type, w.value, w.webhook, w.created_at, w.last_triggered)
          .run();
      }
      for (const event of alerts) {
        await db
          .prepare(
            `INSERT INTO alert_logs (watch_id, label, type, value, matched_at, match, detail)
          VALUES (?, ?, ?, ?, ?, ?, ?)`
          )
          .bind(
            event.watch_id,
            event.label,
            event.type,
            event.value,
            event.matched_at,
            event.match,
            event.detail ?? null
          )
          .run();
      }
    } catch {
      /* non-fatal */
    }
  }

  return alerts;
}

function escapeRegex(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Does a ransomware victim name plausibly belong to a domain? Exact
 * substring first (host-like victim names), then the registrable label as
 * a word match (`kelmarsh.co` → `kelmarsh` hits `Kelmarsh Logistics`;
 * `mail.example.com` → `example`). Shared by domain/email watches and the
 * exposure-check endpoint so both agree.
 */
export function victimMatchesDomain(domain: string, victim: string): boolean {
  const d = domain.toLowerCase().trim();
  const v = victim.toLowerCase();
  if (!d || d.length < 3) return false;
  if (v.includes(d)) return true;
  const labels = d.split('.').filter(Boolean);
  const token = labels.length > 1 ? (labels[labels.length - 2] ?? '') : (labels[0] ?? '');
  if (!token || token.length < 3) return false;
  return new RegExp(`\\b${escapeRegex(token)}\\b`).test(v);
}

/**
 * Send a Telegram notification for a watch alert.
 * Uses the Telegram Bot API directly.
 */
export async function sendTelegramAlert(botToken: string, chatId: string, alert: AlertEvent): Promise<boolean> {
  try {
    const message =
      `🔔 <b>Watch Alert</b>\n\n` +
      `<b>Label:</b> ${alert.label}\n` +
      `<b>Type:</b> ${alert.type}\n` +
      `<b>Match:</b> ${alert.match}\n` +
      (alert.detail ? `<b>Detail:</b> ${alert.detail}\n` : '') +
      `<b>Time:</b> ${alert.matched_at}`;

    const res = await fetch(`https://api.telegram.org/bot${botToken}/sendMessage`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        chat_id: chatId,
        text: message,
        parse_mode: 'HTML',
        disable_web_page_preview: true,
      }),
      signal: AbortSignal.timeout(5000),
    });

    return res.ok;
  } catch {
    return false;
  }
}

/**
 * Format watch alert for Telegram notification.
 */
export function formatTelegramAlert(alert: AlertEvent): string {
  const emoji =
    alert.type === 'ransomware-group'
      ? '💀'
      : alert.type === 'cve-keyword'
        ? '🔓'
        : alert.type === 'actor'
          ? '👤'
          : '🔍';

  return (
    `${emoji} <b>${alert.label}</b>\n` +
    `Type: ${alert.type}\n` +
    `Match: <code>${alert.match}</code>\n` +
    (alert.detail ? `Detail: ${alert.detail}\n` : '') +
    `Time: ${new Date(alert.matched_at).toLocaleString()}`
  );
}
