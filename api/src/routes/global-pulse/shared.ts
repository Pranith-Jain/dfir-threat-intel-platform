import type { Sev } from './types';

/* ─── Cache reader ──────────────────────────────────────────────────────── */

/* ─── Spread static data timestamps across last N hours ────────────── */
export function hoursAgo(maxHours = 24): string {
  return new Date(Date.now() - Math.random() * maxHours * 3600000).toISOString();
}

export const asSev = (s: string | undefined, fallback: Sev = 'medium'): Sev =>
  ['critical', 'high', 'medium', 'low'].includes(s ?? '') ? (s as Sev) : fallback;
