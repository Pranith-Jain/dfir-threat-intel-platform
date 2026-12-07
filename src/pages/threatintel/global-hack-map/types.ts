/** Types + pure helpers for the Global Hack Map-style situation room. */

import type { PulseEvent } from '../global-pulse-types';

type GhmWindow = '24h' | '7d' | '30d';

/** Mirror of /api/v1/cve-recent — kept local so the bundle never imports api/src. */
export interface GhmCve {
  id: string;
  published: string;
  description: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'NONE' | 'UNKNOWN';
  score: number | null;
  kev: boolean;
  kev_added?: string;
  kev_ransomware?: boolean;
  epss?: number;
  epss_percentile?: number;
  vendor?: string;
  product?: string;
  has_exploit?: boolean;
  has_fix?: boolean;
  listed_by?: string[];
  listed_by_count?: number;
  origin?: string;
}

/** Mirror of public/data/cve-intel/vulntracker-trending.json. */

export const CVE_RE = /\bCVE-\d{4}-\d{4,7}\b/i;

/** Only a validated CVE id is ever passed to a prompt or a detail route. */

export const WINDOW_MS: Record<GhmWindow, number> = {
  '24h': 86_400_000,
  '7d': 7 * 86_400_000,
  '30d': 30 * 86_400_000,
};

/** "Microsoft Office" style label from a CVE row's vendor/product fields. */

/** GHM-style signal line: what attackers are actually doing with this CVE. */

/** Mirror of public/data/global-hack-map/incidents.json (GHM RSS feed). */
export interface GhmIncident {
  id: string;
  victim: string;
  title: string;
  description: string;
  status: 'confirmed' | 'reported' | 'claimed' | 'precautionary' | 'disputed';
  type: string;
  actor: string | null;
  records: number | null;
  place: string | null;
  country: string | null;
  lat: number;
  lng: number;
  published: string;
  url: string;
}

export interface GhmPatch {
  key: string;
  vendor: string | null;
  product: string | null;
  cves: string[];
  exploited: boolean;
  ransomware: boolean;
  newsCount: number;
  kevAdded: string | null;
  epss: number | null;
  cvss: number | null;
  domain: string | null;
  title: string;
  who: string;
  fix: string;
  explained: boolean;
  url: string;
}

/** Mirror of public/data/global-hack-map/patches.json (GHM public /api/patch). */

/** Flat row for the Malware / Outages live lists. */

/**
 * Route a dossier's "platform record" link to the RIGHT surface.
 *
 * The situation room mixes three record types: CVEs from the live feeds,
 * breach victims from the GHM RSS mirror and ransomware claims from Global
 * Pulse. Sending all three to `/cve-list?q=…` was misleading — a breach
 * dossier advertised a CVE record that had nothing to do with the victim.
 * CVEs now go straight to their detail page instead of a search query:
 *   cve/<ID>                        → CVE detail (no `?` round-trip)
 *   breach-hub?tab=watch&q=…        → BreachWatch's `q` filter
 *   ransomware-hub?tab=report&group=… → RansomReport's `group` deep link
 */
export function platformRecordFor(args: {
  cve: GhmCve | null;
  incident: GhmIncident | null;
  event: PulseEvent | null;
}): { href: string; label: string } {
  if (args.cve) {
    return { href: `/threatintel/cve/${encodeURIComponent(args.cve.id)}`, label: 'CVE record' };
  }
  const incident = args.incident;
  const event = args.event;
  const text =
    `${incident?.type ?? ''} ${incident?.actor ?? ''} ${incident?.title ?? ''} ${event?.title ?? ''}`.toLowerCase();
  const isRansomware =
    incident?.type?.toLowerCase() === 'ransomware' ||
    event?.cti === 'ransomware' ||
    event?.kind === 'ransomware' ||
    /ransomware|ransom|lockbit|blackcat|alphv|medusa|qilin|akira|cl0p|8base|\bplay\b/i.test(text);

  if (isRansomware) {
    // GHM titles read "Company #269: Claimed by N0n, not confirmed" — the
    // actor is the useful group lookup, not the whole headline.
    const claimed = event?.title?.match(/claimed by\s+([^,;:]+)/i)?.[1]?.trim();
    const group = (incident?.actor ?? claimed ?? incident?.victim ?? event?.title ?? 'ransomware')
      .trim()
      .toLowerCase()
      .replace(/^claimed by\s+/i, '');
    return {
      href: `/threatintel/ransomware-hub?tab=report&group=${encodeURIComponent(group.slice(0, 80))}`,
      label: 'Ransomware group',
    };
  }

  const victim = (incident?.victim ?? event?.title ?? 'breach').trim();
  return {
    href: `/threatintel/breach-hub?tab=watch&q=${encodeURIComponent(victim.slice(0, 120))}`,
    label: 'Breach record',
  };
}
