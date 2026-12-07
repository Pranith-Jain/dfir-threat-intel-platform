type PulseKind =
  | 'ioc_activity'
  | 'reddit'
  | 'telegram'
  | 'x_feed'
  | 'scam'
  | 'breach'
  | 'briefing'
  | 'cyber_attack'
  | 'c2_tracker'
  | 'cisa_advisory'
  | 'blocklist'
  | 'infostealer'
  | 'phishing'
  | 'malware'
  | 'ransomware'
  | 'cybercrime'
  | 'research'
  | 'cve'
  | 'actor_sighting'
  | 'ioc_correlation'
  | 'secret_leak'
  | 'malicious_package'
  | 'exploit'
  | 'github_advisory'
  | 'supply_chain_attacks'
  | 'kev'
  | 'cyberpulse'
  | 'rss'
  | 'honeypot'
  | 'ai_llm_campaign'
  | 'ai_llm_research'
  | 'ai_incident'
  | 'offsec_harness'
  | 'firm'
  | 'maritime';

export interface PulseEvent {
  id: string;
  kind: PulseKind;
  title: string;
  description: string;
  lat: number;
  lng: number;
  magnitude?: number;
  timestamp: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  source: string;
  url?: string;
  country?: string;
  cti?: 'ransomware' | 'cve' | 'ioc' | 'threat' | 'other';
  /** CISA-KEV-listed (confirmed exploited) — rendered as a 0-DAY chip. */
  kev?: boolean;
  /** ctiwatch exploit_status ('poc' | 'weaponized' | 'in_the_wild') — PoC chip. */
  exploitStatus?: string;
  /** Reported by 2+ distinct sources this build — trending chip + rank boost. */
  trending?: boolean;
}

/**
 * Within-severity rank class. Mirrors signalClass() in
 * api/src/routes/global-pulse/converters.ts — keep the two in sync: confirmed
 * harm (ransom victims, KEV 0-days) above vulnerability records, which sit
 * above raw infrastructure observations.
 */

export interface GlobalPulseResponse {
  generated_at: string;
  total_events: number;
  events: PulseEvent[];
  layers: Record<PulseKind, number>;
}

/* ─── Layer config ──────────────────────────────────────────────────────── */

/* ─── Helpers ───────────────────────────────────────────────────────────── */
