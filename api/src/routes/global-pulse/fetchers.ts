import type { PulseEvent } from './types';
import { COUNTRY_COORDS } from './geo';
import { logError } from '../../lib/logger';
import { advisoriesUrl, githubHeaders, type GithubEnv } from '../../lib/github-api';

/* ─── USGS Earthquakes ──────────────────────────────────────────────────── */

/* ─── NASA EONET (Natural Events — storms, volcanoes, floods, fires) ──── */

/* ─── OpenSky Network (Live Flight Data — ADS-B) ─────────────────────── */

/* ─── Static Flight Data (Fallback) ───────────────────────────────────── */

/* ─── GDACS (Global Disaster Alerts) ──────────────────────────────────── */

/* ─── Feodo Tracker (Botnet C2 Infrastructure) ─────────────────────────── */

// Multi-source live C2 infrastructure. Was Feodo-only (~1 online geo-located
// host); now also pulls live Cobalt Strike beacons (CriticalPathSecurity) and
// the C2IntelFeeds 30-day IP:port+framework set so the C2 layer reflects the
// real C2 surface. Feodo carries a country → globe markers; the IP-only feeds
// are non-geo → CTI feed panel. Deduped by IP across all sources.
//
// Caps are deliberately tight (25/15/15): every row here is stamped at fetch
// time and severity critical/high, so an uncapped C2 triple-source permanently
// tops any severity-first sort above ransomware victims and 0-day CVEs with
// real (older) timestamps. Volume discipline here is what keeps the pulse
// about threats, not infrastructure inventory.
export async function fetchBotnetC2(): Promise<PulseEvent[]> {
  const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;
  const get = (url: string, ms = 8000) =>
    fetch(url, { signal: AbortSignal.timeout(ms), headers: { 'user-agent': 'pranithjain-dfir/1.0' } });
  const events: PulseEvent[] = [];
  const seen = new Set<string>();

  // Feodo Tracker's anonymous bulk download retired on 2026-10-21 (all legacy
  // abuse.ch downloads/export URLs now 410 — see CLAUDE.md and
  // scripts/abusech-auth-guard.test.mjs). It was the only geo-tagged C2 feed
  // here, so this layer is now feed-only: the two active GitHub C2 feeds below
  // carry IPs but no country, and must not be invented from COUNTRY_COORDS.
  // If ABUSECH_AUTH_KEY is configured, use abuseChFeedRequestForEnv() from
  // api/src/lib/abusech.ts for authenticated ThreatFox IOC data instead.
  // Never hand-roll an abuse.ch URL here.

  // 2) CriticalPathSecurity — live Cobalt Strike beacon IPs (non-geo → feed).
  try {
    const res = await get(
      'https://raw.githubusercontent.com/CriticalPathSecurity/Public-Intelligence-Feeds/master/cobaltstrike_ips.txt'
    );
    if (res.ok) {
      const ips = [
        ...new Set(
          (await res.text())
            .split('\n')
            .map((l) => l.trim())
            .filter((l) => IPV4.test(l))
        ),
      ];
      for (const ip of ips.slice(0, 15)) {
        if (seen.has(ip)) continue;
        seen.add(ip);
        events.push({
          id: `c2-cs-${ip}`,
          kind: 'c2_tracker' as const,
          title: `Cobalt Strike C2 — ${ip}`,
          description: 'Live Cobalt Strike beacon · CriticalPathSecurity',
          lat: 0,
          lng: 0,
          timestamp: new Date().toISOString(),
          severity: 'critical' as const,
          source: 'CriticalPathSecurity',
          url: `https://www.shodan.io/host/${ip}`,
        });
      }
    }
  } catch (_catchErr) {
    logError('handler failed', _catchErr);
    /* skip source */
  }

  // 3) C2IntelFeeds (drb-ra) — IP,port,framework over a 30-day window (non-geo → feed).
  try {
    const res = await get(
      'https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/IPPortC2s-30day.csv',
      10000
    );
    if (res.ok) {
      let added = 0;
      for (const line of (await res.text()).split('\n').slice(1)) {
        if (added >= 15) break;
        const [ip, port, ...rest] = line.split(',');
        if (!ip || !IPV4.test(ip) || seen.has(ip)) continue;
        seen.add(ip);
        const framework =
          (rest.join(',') || 'C2')
            .replace(/^Possible\s+/i, '')
            .replace(/\s*C2 IP\s*$/i, '')
            .trim() || 'C2';
        events.push({
          id: `c2-intel-${ip}-${port || '0'}`,
          kind: 'c2_tracker' as const,
          title: `${framework} C2 — ${ip}${port ? `:${port}` : ''}`,
          description: 'C2IntelFeeds · 30-day',
          lat: 0,
          lng: 0,
          timestamp: new Date().toISOString(),
          severity: 'high' as const,
          source: 'C2IntelFeeds',
          url: `https://www.shodan.io/host/${ip}`,
        });
        added++;
      }
    }
  } catch (_catchErr) {
    logError('handler failed', _catchErr);
    /* skip source */
  }

  return events;
}

/* ─── SANS DShield Top Attackers ───────────────────────────────────────── */

export async function fetchDShieldAttackers(): Promise<PulseEvent[]> {
  try {
    const res = await fetch('https://isc.sans.edu/api/sources/attacks/20?json', {
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) return [];
    const data = (await res.json()) as Array<{
      ip: string;
      attacks: number;
      count: number;
      firstseen: string;
      lastseen: string;
    }>;
    return data.slice(0, 20).map((a) => {
      // Use a deterministic "random" based on IP for consistent positioning
      const ipHash = a.ip.split('.').reduce((h, o) => (h * 11 + parseInt(o)) % 360, 0);
      const lat = 20 + (ipHash % 50);
      const lng = -180 + ((ipHash * 7) % 360);
      return {
        id: `dshield-${a.ip}`,
        kind: 'cyber_attack' as const,
        title: `Mass Scanner — ${a.ip}`,
        description: `${a.attacks.toLocaleString()} attacks · ${a.count.toLocaleString()} targets · Since ${a.firstseen}`,
        lat,
        lng,
        timestamp: a.lastseen || new Date().toISOString(),
        severity: a.attacks > 5000 ? ('critical' as const) : a.attacks > 1000 ? ('high' as const) : ('medium' as const),
        source: 'SANS DShield',
        url: `https://isc.sans.edu/ipinfo.html?ip=${a.ip}`,
      };
    });
  } catch (_catchErr) {
    logError('handler failed', _catchErr);
    return [];
  }
}

/* ─── Emerging Threats Compromised IPs ─────────────────────────────────── */

export async function fetchCompromisedIPs(): Promise<PulseEvent[]> {
  try {
    const res = await fetch('https://rules.emergingthreats.net/blockrules/compromised-ips.txt', {
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) return [];
    const text = await res.text();
    const ips = text
      .split('\n')
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith('#'))
      .slice(0, 30);
    return ips.map((ip, idx) => {
      const ipHash = ip.split('.').reduce((h, o) => (h * 11 + parseInt(o || '0')) % 360, 0);
      const lat = 20 + (ipHash % 50);
      const lng = -180 + ((ipHash * 7) % 360);
      return {
        id: `compromised-${ip}-${idx}`,
        kind: 'cyber_attack' as const,
        title: `Compromised Host — ${ip}`,
        description: 'Listed by Emerging Threats (Proofpoint) as compromised',
        lat,
        lng,
        timestamp: new Date().toISOString(),
        severity: 'high' as const,
        source: 'Emerging Threats',
      };
    });
  } catch (_catchErr) {
    logError('fetchCompromisedIPs failed', _catchErr);
    return [];
  }
}

/* ─── Blocklist.de Attackers ───────────────────────────────────────────── */

export async function fetchBlocklistAttackers(): Promise<PulseEvent[]> {
  try {
    const res = await fetch('https://lists.blocklist.de/lists/all.txt', {
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) return [];
    const text = await res.text();
    const ips = text
      .split('\n')
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith('#'))
      .slice(0, 30);
    return ips.map((ip, idx) => {
      const ipHash = ip.split('.').reduce((h, o) => (h * 11 + parseInt(o || '0')) % 360, 0);
      const lat = 20 + (ipHash % 50);
      const lng = -180 + ((ipHash * 7) % 360);
      return {
        id: `blocklist-${ip}-${idx}`,
        kind: 'cyber_attack' as const,
        title: `Attacker — ${ip}`,
        description: 'Listed by Blocklist.de for malicious activity',
        lat,
        lng,
        timestamp: new Date().toISOString(),
        severity: 'high' as const,
        source: 'Blocklist.de',
      };
    });
  } catch (_catchErr) {
    logError('fetchBlocklistAttackers failed', _catchErr);
    return [];
  }
}

/* ─── CISA Known Exploited Vulnerabilities ─────────────────────────────── */

export async function fetchCisaKev(): Promise<PulseEvent[]> {
  try {
    const res = await fetch('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', {
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) return [];
    const data = (await res.json()) as {
      vulnerabilities?: Array<{
        cveID: string;
        vendorProject: string;
        product: string;
        vulnerabilityName: string;
        dateAdded: string;
        shortDescription: string;
        requiredAction: string;
        dueDate: string;
      }>;
    };
    // Get recently added KEVs (last 30 days)
    const thirtyDaysAgo = new Date(Date.now() - 30 * 86400000).toISOString().split('T')[0] ?? '';
    return (data.vulnerabilities ?? [])
      .filter((v) => v.dateAdded >= thirtyDaysAgo)
      .slice(0, 20)
      .map((v) => ({
        id: `kev-${v.cveID}`,
        kind: 'cisa_advisory' as const,
        title: `${v.cveID} — ${v.vendorProject} ${v.product}`,
        description: v.vulnerabilityName + '. ' + v.shortDescription.slice(0, 100),
        lat: 38.9, // Washington DC area (CISA)
        lng: -77.05,
        timestamp: v.dateAdded,
        severity: 'critical' as const,
        source: 'CISA KEV',
        url: `https://nvd.nist.gov/vuln/detail/${v.cveID}`,
      }));
  } catch (_catchErr) {
    logError('handler failed', _catchErr);
    return [];
  }
}

/* ─── URLhaus Malware URLs ─────────────────────────────────────────────── */

export async function fetchUrlhaus(): Promise<PulseEvent[]> {
  try {
    // URLhaus API may require auth or be rate-limited — fail gracefully
    const res = await fetch('https://urlhaus-api.abuse.ch/v1/urls/recent/limit/30/', {
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) return [];
    const data = (await res.json()) as {
      query_status?: string;
      urls?: Array<{
        id: number;
        url: string;
        url_status: string;
        date_added: string;
        threat: string;
        tags?: string[];
        report?: {
          country?: string;
        };
      }>;
    };
    if (data.query_status !== 'ok' || !data.urls?.length) return [];
    return data.urls
      .filter((u) => u.url_status === 'online')
      .slice(0, 20)
      .map((u) => {
        const cc = u.report?.country;
        const coords = cc ? COUNTRY_COORDS[cc] : null;
        return {
          id: `urlhaus-${u.id}`,
          kind: 'malware' as const,
          title: u.url.slice(0, 80),
          description: `Malware URL · ${u.threat} · Tags: ${(u.tags ?? []).join(', ') || 'none'}`,
          lat: coords ? coords[0] + (Math.random() - 0.5) * 2 : 0,
          lng: coords ? coords[1] + (Math.random() - 0.5) * 3 : 0,
          timestamp: u.date_added || new Date().toISOString(),
          severity: u.threat === 'malware_download' ? ('critical' as const) : ('high' as const),
          source: 'URLhaus',
          url: u.url,
          country: cc,
        };
      });
  } catch (_catchErr) {
    logError('handler failed', _catchErr);
    return [];
  }
}

/* ─── Supply Chain Attacks (supplychainattack.org primary, GHSA fallback) ─ */

export async function fetchSupplyChain(env?: GithubEnv): Promise<PulseEvent[]> {
  // PRIMARY: supplychainattack.org incident catalog (npm/PyPI/container/
  // AI-agents). Currently 402-gated; on any failure fall back to the GitHub
  // malware advisory set below. Non-geo (lat/lng 0) — surfaces in the
  // feed/ticker, not the globe. At most two direct fetches.
  try {
    const res = await fetch('https://supplychainattack.org/incidents.json', {
      signal: AbortSignal.timeout(8000),
      headers: { 'user-agent': 'pranithjain-dfir/1.0', accept: 'application/json' },
    });
    if (res.ok) {
      const data = (await res.json()) as {
        incidents?: Array<{
          id?: string;
          title?: string;
          summary?: string;
          status?: string;
          severity?: string;
          ecosystems?: string[];
          disclosedDate?: string;
          url?: string;
          iocs?: { packages?: string[] };
        }>;
      };
      const incidents = Array.isArray(data.incidents) ? data.incidents : [];
      if (incidents.length > 0) {
        const SEV = new Set(['critical', 'high', 'medium', 'low']);
        return incidents.slice(0, 30).map((i, idx) => {
          const sevRaw = typeof i.severity === 'string' ? i.severity.toLowerCase() : '';
          const severity = (SEV.has(sevRaw) ? sevRaw : 'high') as PulseEvent['severity'];
          const eco = Array.isArray(i.ecosystems) ? i.ecosystems.join(', ') : '';
          const pkgs = i.iocs?.packages?.length ?? 0;
          const desc =
            `${eco}${eco && pkgs ? ' · ' : ''}${pkgs ? `${pkgs} package${pkgs === 1 ? '' : 's'}` : ''}${i.status ? ` · ${i.status}` : ''}`.trim() ||
            (typeof i.summary === 'string' ? i.summary.slice(0, 200) : '');
          return {
            id: `sca-${i.id ?? idx}`,
            kind: 'supply_chain_attacks' as const,
            title: (i.title ?? 'Supply-chain incident').slice(0, 140),
            description: desc,
            lat: 0,
            lng: 0,
            timestamp: i.disclosedDate || new Date().toISOString(),
            severity,
            source: 'supplychainattack.org',
            url: typeof i.url === 'string' && /^https?:\/\//.test(i.url) ? i.url : undefined,
            cti: 'other' as const,
          };
        });
      }
    }
  } catch (_catchErr) {
    logError('primary supplychainattack.org failed', _catchErr);
  }
  return fetchSupplyChainGhsaFallback(env);
}

/** FALLBACK: GitHub malware advisories when the primary catalog is down. */
async function fetchSupplyChainGhsaFallback(env?: GithubEnv): Promise<PulseEvent[]> {
  try {
    const res = await fetch(advisoriesUrl({ type: 'malware', per_page: 30, sort: 'published', direction: 'desc' }), {
      signal: AbortSignal.timeout(8000),
      // Authenticated when GITHUB_TOKEN is set: this is the dashboard's
      // only malware-advisory source once supplychainattack.org stays 402-gated,
      // and an anonymous 403 empties the supply-chain card silently.
      headers: githubHeaders(env),
    });
    if (!res.ok) return [];
    const data = (await res.json()) as Array<{
      ghsa_id?: string;
      summary?: string;
      severity?: string;
      html_url?: string;
      published_at?: string;
      vulnerabilities?: Array<{ package?: { ecosystem?: string; name?: string } }>;
    }>;
    const SEV = new Set(['critical', 'high', 'medium', 'low']);
    return (Array.isArray(data) ? data : []).slice(0, 30).map((a, idx) => {
      const sevRaw = typeof a.severity === 'string' ? a.severity.toLowerCase() : '';
      const severity = (SEV.has(sevRaw) ? sevRaw : 'high') as PulseEvent['severity'];
      const vulns = Array.isArray(a.vulnerabilities) ? a.vulnerabilities : [];
      const ecos = [...new Set(vulns.map((v) => v.package?.ecosystem).filter(Boolean))].join(', ');
      const pkgs = [...new Set(vulns.map((v) => v.package?.name).filter(Boolean))];
      const desc =
        `${ecos}${ecos && pkgs.length ? ' · ' : ''}${pkgs.length ? `${pkgs.length} package${pkgs.length === 1 ? '' : 's'}: ${pkgs.slice(0, 3).join(', ')}` : ''}`.trim() ||
        (typeof a.summary === 'string' ? a.summary.slice(0, 200) : '');
      const ghsaId = typeof a.ghsa_id === 'string' ? a.ghsa_id : '';
      const url =
        typeof a.html_url === 'string' && /^https?:\/\//.test(a.html_url)
          ? a.html_url
          : ghsaId
            ? `https://github.com/advisories/${ghsaId}`
            : undefined;
      return {
        id: `sca-${ghsaId || idx}`,
        kind: 'supply_chain_attacks' as const,
        title: (a.summary ?? 'Supply-chain incident').slice(0, 140),
        description: desc,
        lat: 0,
        lng: 0,
        timestamp: a.published_at || new Date().toISOString(),
        severity,
        source: 'GitHub Security Advisories',
        url,
        cti: 'other' as const,
      };
    });
  } catch (_catchErr) {
    logError('handler failed', _catchErr);
    return [];
  }
}
