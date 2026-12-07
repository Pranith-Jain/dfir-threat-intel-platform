import type { Context } from 'hono';
import type { Env } from '../env';
import { logError } from '../lib/logger';
import { respondError } from '../lib/api-error';

const HIBP_RANGE = 'https://api.pwnedpasswords.com/range';
const XON_BASE = 'https://api.xposedornot.com/v1';
const LEAKCHECK_BASE = 'https://leakcheck.io/api/public';
const BREACHVIP_SEARCH = 'https://breach.vip/api/search';
const UA = 'Mozilla/5.0 (compatible; pranithjain-dfir/1.0; +https://pranithjain.qzz.io)';
const PREFIX_RE = /^[A-Fa-f0-9]{5}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const DOMAIN_RE = /^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/;

// ─── shared types ────────────────────────────────────────────────────────────

type BreachSource =
  'xposedornot' | 'leakcheck' | 'leakix' | 'proxynova' | 'hudsonrock' | 'projectdiscovery' | 'breachvip';

interface BreachEntry {
  name: string;
  domain?: string;
  breach_date?: string;
  description?: string;
  pwn_count?: number;
  data_classes?: string[];
  logo?: string;
  source: BreachSource;
}

interface BreachEmailResponse {
  email: string;
  found: boolean;
  /** First source that contributed a real breach entry, or empty string. */
  source: string;
  sources_queried: string[];
  breach_count: number;
  breaches: BreachEntry[];
  /**
   * Free, keyless email-verification result (throwaway.sslboard.com +
   * rapid-email-verifier.fly.dev merged). Always populated — a status
   * of 'unknown' with both `sources` flags false is what we return when
   * both free APIs were unreachable. The verifier is a deliverability
   * check, NOT a breach source, so it lives in a separate field rather
   * than `sources_queried` / `breaches`.
   */
  verification: EmailVerification;
}

interface BreachDomainEntry {
  name: string;
  breach_date?: string;
  pwn_count?: number;
  description?: string;
  domain?: string;
  data_classes?: string[];
  logo?: string;
  source: BreachSource;
}

interface BreachDomainResponse {
  domain: string;
  found: boolean;
  /** First source that contributed a real breach entry, or empty string. */
  source: string;
  sources_queried: string[];
  breach_count: number;
  breaches: BreachDomainEntry[];
}

// ─── XposedOrNot response shapes ────────────────────────────────────────────

interface XonBreachDetail {
  breach: string;
  details: string;
  domain: string;
  industry: string;
  logo: string;
  password_risk: string;
  references: string;
  searchable: string;
  verified: string;
  xposed_data: string;
  xposed_date: string;
  xposed_records: number;
  added?: string;
}

interface XonBreachAnalyticsResponse {
  ExposedBreaches: { breaches_details: XonBreachDetail[] } | null;
  BreachesSummary?: { site: string } | null;
  BreachMetrics?: unknown;
  ExposedPastes?: unknown;
}

interface XonDomainBreachEntry {
  breachID: string;
  breachedDate: string;
  addedDate?: string;
  domain: string;
  industry?: string;
  logo?: string;
  passwordRisk?: string;
  searchable?: boolean;
  sensitive?: boolean;
  verified?: boolean;
  exposedData?: string[];
  exposedRecords?: number;
  exposureDescription?: string;
  referenceURL?: string;
}

interface XonDomainResponse {
  status: string;
  message: string | null;
  exposedBreaches: XonDomainBreachEntry[];
}

// ─── LeakCheck response shapes ────────────────────────────────────────────────

interface LeakCheckSource {
  name: string;
  date?: string;
}

interface LeakCheckResponse {
  success: boolean;
  found: number;
  sources?: LeakCheckSource[];
  fields?: string[];
  error?: string;
}

// ─── BreachVIP response shapes ────────────────────────────────────────────────

interface BreachVipResult {
  /** Breach / dataset name (e.g. "Dropbox", "LinkedIn"). */
  source: string;
  categories?: string | string[];
  /** Additional properties are the actual field values (email, password, …). */
  [key: string]: unknown;
}

interface BreachVipResponse {
  results?: BreachVipResult[];
  error?: string;
}

/**
 * Map breach.vip field keys to human-readable data-class labels. Used to
 * derive `data_classes` from the keys present in each result record — we
 * never surface the raw credential values themselves, only which *types*
 * of data were exposed (consistent with the HIBP / XposedOrNot pattern).
 */
const BREACHVIP_FIELD_LABELS: Record<string, string> = {
  email: 'Email addresses',
  password: 'Passwords',
  username: 'Usernames',
  name: 'Names',
  phone: 'Phone numbers',
  domain: 'Domains',
  ip: 'IP addresses',
  uuid: 'Minecraft UUIDs',
  steamid: 'Steam IDs',
  discordid: 'Discord IDs',
};

/**
 * Group raw breach.vip result records by their `source` (breach name) and
 * synthesize metadata-only entries — one per breach, with a record count
 * and the set of exposed data classes. Raw credential values are never
 * included in the output; only counts and data-class labels.
 *
 * Capped at 50 breach entries to keep the response payload reasonable
 * (breach.vip returns up to 10 000 records per query).
 */
function groupBreachVipResults(results: BreachVipResult[]): BreachEntry[] {
  const groups = new Map<string, { count: number; fields: Set<string> }>();
  for (const r of results) {
    const name = r.source || 'Unknown';
    const g = groups.get(name) ?? { count: 0, fields: new Set<string>() };
    g.count++;
    for (const key of Object.keys(r)) {
      if (key !== 'source' && key !== 'categories' && BREACHVIP_FIELD_LABELS[key]) {
        g.fields.add(key);
      }
    }
    groups.set(name, g);
  }
  const sorted = Array.from(groups.entries()).sort((a, b) => b[1].count - a[1].count);
  const capped = sorted.slice(0, 50);
  const totalRecords = results.length;
  return capped.map(([name, g]) => ({
    name,
    pwn_count: g.count,
    data_classes: Array.from(g.fields)
      .map((f) => BREACHVIP_FIELD_LABELS[f])
      .filter((v): v is string => Boolean(v)),
    description:
      `${g.count.toLocaleString('en-US')} record(s) from ${name} via BreachVIP ` +
      `(10B+ record corpus${totalRecords > 10000 ? '; capped at 10 000' : ''})`,
    source: 'breachvip' as const,
  }));
}

/**
 * Query breach.vip for an email address. Searches the `email` field and
 * groups results by breach source. Returns metadata-only entries (counts +
 * data classes) — raw credentials are never surfaced.
 *
 * breach.vip is free, keyless, and rate-limited to 15 req/min. The site
 * sits behind a Cloudflare managed challenge that may block non-browser
 * clients; on any non-JSON or error response we degrade gracefully to []
 * (same pattern as every other source helper).
 */
async function queryBreachVipEmail(email: string): Promise<BreachEntry[]> {
  try {
    const res = await fetch(BREACHVIP_SEARCH, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json', 'user-agent': UA },
      body: JSON.stringify({ term: email, fields: ['email'] }),
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) return [];
    const ct = res.headers.get('content-type') ?? '';
    if (!ct.includes('json')) return [];
    const data = (await res.json()) as BreachVipResponse;
    if (!data.results || data.results.length === 0) return [];
    return groupBreachVipResults(data.results);
  } catch (_catchErr) {
    logError('queryBreachVipEmail failed', _catchErr);
    return [];
  }
}

/**
 * Query breach.vip for a domain. Searches the `domain` field and groups
 * results by breach source. Same metadata-only approach as the email
 * variant — counts + data classes, no raw credentials.
 */
async function queryBreachVipDomain(domain: string): Promise<BreachDomainEntry[]> {
  try {
    const res = await fetch(BREACHVIP_SEARCH, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json', 'user-agent': UA },
      body: JSON.stringify({ term: domain, fields: ['domain'] }),
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) return [];
    const ct = res.headers.get('content-type') ?? '';
    if (!ct.includes('json')) return [];
    const data = (await res.json()) as BreachVipResponse;
    if (!data.results || data.results.length === 0) return [];
    return groupBreachVipResults(data.results).map((e) => ({
      name: e.name,
      pwn_count: e.pwn_count,
      data_classes: e.data_classes,
      description: e.description,
      domain,
      source: 'breachvip' as const,
    }));
  } catch (_catchErr) {
    logError('queryBreachVipDomain failed', _catchErr);
    return [];
  }
}

// ─── internal query helpers ──────────────────────────────────────────────────

async function queryXonEmail(email: string): Promise<BreachEntry[]> {
  const upstream = await fetch(`${XON_BASE}/breach-analytics?email=${encodeURIComponent(email)}`, {
    headers: { 'user-agent': UA, accept: 'application/json' },
    signal: AbortSignal.timeout(8000),
  });
  if (!upstream.ok) return [];
  const data = (await upstream.json()) as XonBreachAnalyticsResponse;
  const details = data?.ExposedBreaches?.breaches_details;
  if (!details || details.length === 0) return [];
  return details.map((d) => ({
    name: d.breach,
    domain: d.domain || undefined,
    breach_date: d.xposed_date || undefined,
    description: d.details || undefined,
    pwn_count: typeof d.xposed_records === 'number' ? d.xposed_records : Number(d.xposed_records) || undefined,
    data_classes: d.xposed_data ? d.xposed_data.split(';').filter(Boolean) : undefined,
    logo: d.logo || undefined,
    source: 'xposedornot' as const,
  }));
}

async function queryLcEmail(email: string): Promise<BreachEntry[]> {
  const upstream = await fetch(`${LEAKCHECK_BASE}?check=${encodeURIComponent(email)}`, {
    headers: { 'user-agent': UA, accept: 'application/json' },
    signal: AbortSignal.timeout(8000),
  });
  if (!upstream.ok) return [];
  const data = (await upstream.json()) as LeakCheckResponse;
  if (!data.success || data.error === 'Not found' || !data.sources) return [];
  return data.sources.map((s) => ({
    name: s.name,
    breach_date: s.date || undefined,
    data_classes: data.fields ? [...data.fields] : undefined,
    source: 'leakcheck' as const,
  }));
}

// ─── additional source query helpers ────────────────────────────────────────

async function queryLeakIx(q: string): Promise<BreachEntry[]> {
  try {
    const res = await fetch(`https://leakix.net/search?q=${encodeURIComponent(q)}`, {
      headers: { accept: 'application/json', 'user-agent': UA },
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) return [];
    const parsed: unknown = await res.json();
    // LeakIX normally returns an array, but error/rate-limit responses are
    // objects ({error: ...}) — guard so data.slice can't throw.
    if (!Array.isArray(parsed)) return [];
    const data = parsed as Array<{
      ip?: string;
      port?: number;
      leak?: { id: string; leak_type: string; leak_data: string; created_at: string };
    }>;
    return data.slice(0, 20).map((r) => ({
      name: r.leak?.leak_type || 'leakix_result',
      domain: r.ip,
      breach_date: r.leak?.created_at?.slice(0, 10),
      description: `${r.ip}:${r.port} — ${r.leak?.leak_data || 'no details'}`,
      source: 'leakix' as const,
    }));
  } catch (_catchErr) {
    logError('queryLeakIx failed', _catchErr);
    return [];
  }
}

async function queryProxyNova(q: string): Promise<BreachEntry[]> {
  try {
    const res = await fetch(`https://api.proxynova.com/comb?query=${encodeURIComponent(q)}&limit=50`, {
      headers: { accept: 'application/json', 'user-agent': UA },
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) return [];
    const data = (await res.json()) as { count: number; lines: string[] };
    return data.count > 0
      ? [
          {
            name: 'ProxyNova COMB',
            description: `${data.count} combolist entries found`,
            pwn_count: data.count,
            source: 'proxynova' as const,
          },
        ]
      : [];
  } catch (_catchErr) {
    logError('queryProxyNova failed', _catchErr);
    return [];
  }
}

async function queryHudsonRockEmail(email: string): Promise<BreachEntry[]> {
  try {
    const res = await fetch(
      `https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email=${encodeURIComponent(email)}`,
      {
        headers: { accept: 'application/json', 'user-agent': UA },
        signal: AbortSignal.timeout(8000),
      }
    );
    if (!res.ok) return [];
    const data = (await res.json()) as {
      data: Array<{
        stealer_family: string;
        date_compromised: string;
        date_uploaded: string;
        credentials: Array<{ domain: string; url: string }>;
      }>;
    };
    if (!data.data?.length) return [];
    const totalCreds = data.data.reduce((s, e) => s + e.credentials.length, 0);
    return data.data.slice(0, 10).map((e) => ({
      name: `HudsonRock: ${e.stealer_family}`,
      breach_date: e.date_compromised?.slice(0, 10),
      description: `${e.credentials.length} credentials from ${e.stealer_family} stealer`,
      domain: e.credentials[0]?.domain,
      pwn_count: totalCreds,
      source: 'hudsonrock' as const,
    }));
  } catch (_catchErr) {
    logError('queryHudsonRockEmail failed', _catchErr);
    return [];
  }
}

async function queryHudsonRockDomain(domain: string): Promise<BreachDomainEntry[]> {
  // The by-domain endpoint returns aggregate exposure (compromised employees,
  // users, third parties) rather than a per-record list, so we synthesize ONE
  // summary entry ONLY when there is real exposure (total > 0) — same honest
  // count-guard as queryProjectDiscovery, keeping the `found` flag truthful.
  try {
    const res = await fetch(
      `https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain=${encodeURIComponent(domain)}`,
      {
        headers: { accept: 'application/json', 'user-agent': UA },
        signal: AbortSignal.timeout(8000),
      }
    );
    if (!res.ok) return [];
    const data = (await res.json()) as {
      total?: number;
      employees?: number;
      users?: number;
      third_parties?: number;
      logo?: string;
      last_employee_compromised?: string;
      last_user_compromised?: string;
    };
    const total = typeof data.total === 'number' ? data.total : 0;
    if (total <= 0) return [];
    const employees = data.employees ?? 0;
    const users = data.users ?? 0;
    const thirdParties = data.third_parties ?? 0;
    const lastCompromised = data.last_user_compromised || data.last_employee_compromised;
    return [
      {
        name: 'HudsonRock: domain stealer-log exposure',
        breach_date: lastCompromised ? lastCompromised.slice(0, 10) : undefined,
        pwn_count: total,
        description:
          `${employees.toLocaleString()} compromised employee(s), ${users.toLocaleString()} compromised ` +
          `user(s) and ${thirdParties.toLocaleString()} third-party exposure(s) from infostealer logs.`,
        domain,
        logo: data.logo || undefined,
        source: 'hudsonrock' as const,
      },
    ];
  } catch (_catchErr) {
    logError('handler failed', _catchErr);
    return [];
  }
}

interface PdLeakStats {
  combolist_exposure?: Array<{ combolist_exposure?: number }>;
  leak_user_count?: Array<{ user?: number }>;
  leak_devices_count?: Array<{ devices?: number }>;
}

/** Read the first element's numeric field from a PD stats array. */
function pdFirstNum(arr: Array<Record<string, unknown>> | undefined, field: string): number {
  const v = arr?.[0]?.[field];
  return typeof v === 'number' ? v : 0;
}

async function queryProjectDiscovery(email: string): Promise<BreachEntry[]> {
  // ProjectDiscovery's leak-stats endpoint returns aggregate exposure (combolist
  // hits, leaked-credential count, infected devices) rather than a per-breach
  // list. We synthesize ONE summary entry ONLY when there is real exposure
  // (count > 0) — so the aggregate `found` flag stays honest and a reachable-
  // but-clean address doesn't get a phantom breach.
  try {
    const res = await fetch(`https://api.projectdiscovery.io/v1/leaks/stats/email?email=${encodeURIComponent(email)}`, {
      headers: { accept: 'application/json', 'user-agent': UA },
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) return [];
    const stats = (await res.json()) as PdLeakStats;
    const combolists = pdFirstNum(stats.combolist_exposure, 'combolist_exposure');
    const users = pdFirstNum(stats.leak_user_count, 'user');
    const devices = pdFirstNum(stats.leak_devices_count, 'devices');
    const count = Math.max(combolists, users);
    if (count <= 0) return [];
    return [
      {
        name: 'Credential exposure (stealer logs & combolists)',
        pwn_count: count,
        description:
          `Seen in ${combolists.toLocaleString()} combolist exposure(s) and ${users.toLocaleString()} leaked ` +
          `credential record(s)${devices > 0 ? ` across ${devices.toLocaleString()} infected device(s)` : ''}, ` +
          `aggregated by ProjectDiscovery from infostealer logs and breach datasets.`,
        data_classes: ['Email addresses', 'Passwords', 'Infostealer logs'],
        source: 'projectdiscovery' as const,
      },
    ];
  } catch (_catchErr) {
    logError('queryProjectDiscovery failed', _catchErr);
    return [];
  }
}

async function queryProjectDiscoveryDomain(domain: string): Promise<BreachDomainEntry[]> {
  // Same shape as the email endpoint — aggregate combolist exposure and
  // per-domain leaked-credential samples. Synthesize ONE summary entry ONLY
  // when there is real exposure so a reachable-but-clean domain doesn't get
  // a phantom breach.
  try {
    const res = await fetch(
      `https://api.projectdiscovery.io/v1/leaks/stats/domain?domain=${encodeURIComponent(domain)}`,
      {
        headers: { accept: 'application/json', 'user-agent': UA },
        signal: AbortSignal.timeout(8000),
      }
    );
    if (!res.ok) return [];
    const stats = (await res.json()) as PdLeakStats;
    const combolists = pdFirstNum(stats.combolist_exposure, 'combolist_exposure');
    const users = pdFirstNum(stats.leak_user_count, 'user');
    const devices = pdFirstNum(stats.leak_devices_count, 'devices');
    const count = Math.max(combolists, users);
    if (count <= 0) return [];
    return [
      {
        name: 'Domain credential exposure (stealer logs & combolists)',
        domain,
        pwn_count: count,
        description:
          `Seen in ${combolists.toLocaleString()} combolist exposure(s) and ${users.toLocaleString()} leaked ` +
          `credential record(s)${devices > 0 ? ` across ${devices.toLocaleString()} infected device(s)` : ''}, ` +
          `aggregated by ProjectDiscovery from infostealer logs and breach datasets.`,
        source: 'projectdiscovery' as const,
      },
    ];
  } catch (_catchErr) {
    logError('handler failed', _catchErr);
    return [];
  }
}

/**
 * Combined email-verification result. Sourced from two free, keyless
 * public APIs (throwaway.sslboard.com + rapid-email-verifier.fly.dev)
 * merged into one shape so the client only has to render a single card.
 * The `sources` field records which APIs actually answered, useful for
 * the UI's tooltip ("verified by 2 of 2 free services").
 *
 * - `disposable` is true if EITHER source flags it as throwaway.
 * - `hasMx` is true if EITHER source confirms MX records exist.
 * - `status` is the headline verdict ("deliverable" | "undeliverable" |
 *   "risky" | "unknown"). Computed in `queryEmailVerification` below.
 * - `score` is a 0-100 confidence derived from the booleans; no source
 *   publishes a number directly, so this is a local heuristic, NOT
 *   a vendor-published metric. Documented in `deriveVerificationScore`.
 */
interface EmailVerification {
  status: 'deliverable' | 'undeliverable' | 'risky' | 'unknown';
  /** 0-100 confidence derived from the booleans (see `deriveVerificationScore`). */
  score: number;
  isDisposable: boolean;
  hasMx: boolean;
  validTld: boolean;
  domainExists: boolean;
  syntaxValid: boolean;
  isRole: boolean;
  isAlias: boolean;
  /** Which of the two free APIs answered. */
  sources: {
    throwaway: boolean;
    rapid: boolean;
  };
}

/** Per-source raw payload from throwaway.sslboard.com. */
interface ThrowawayResponse {
  email?: string;
  domain?: string;
  valid_tld?: boolean;
  has_mx?: boolean;
  disposable?: boolean;
  should_reject?: boolean;
}

/** Per-source raw payload from rapid-email-verifier.fly.dev. */
interface RapidResponse {
  email?: string;
  validations?: {
    syntax?: boolean;
    domain_exists?: boolean;
    mx_records?: boolean;
  };
  status?: 'VALID' | 'INVALID' | 'RISKY' | string;
  is_disposable?: boolean;
  is_role_account?: boolean;
  is_alias?: boolean;
}

/**
 * Free, keyless disposable / MX / TLD check.
 * Source: https://throwaway.sslboard.com/  (open source,
 * https://github.com/sslboard/throwaway). Returns `null` on failure so
 * the caller can fall back to the other source.
 */
async function queryThrowaway(email: string): Promise<ThrowawayResponse | null> {
  try {
    const res = await fetch(`https://throwaway.sslboard.com/check?email=${encodeURIComponent(email)}`, {
      headers: { accept: 'application/json', 'user-agent': UA },
      signal: AbortSignal.timeout(6000),
    });
    if (!res.ok) return null;
    return (await res.json()) as ThrowawayResponse;
  } catch (_catchErr) {
    logError('queryThrowaway failed', _catchErr);
    return null;
  }
}

/**
 * Free, keyless syntax + domain + MX + role + alias check.
 * Source: https://rapid-email-verifier.fly.dev/
 * (open source, https://github.com/umuterturk/email-verifier). Returns
 * `null` on failure so the caller can fall back to the other source.
 */
async function queryRapid(email: string): Promise<RapidResponse | null> {
  try {
    const res = await fetch(`https://rapid-email-verifier.fly.dev/api/validate?email=${encodeURIComponent(email)}`, {
      headers: { accept: 'application/json', 'user-agent': UA },
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) return null;
    return (await res.json()) as RapidResponse;
  } catch (_catchErr) {
    logError('queryRapid failed', _catchErr);
    return null;
  }
}

/**
 * Compute a 0-100 score from the combined boolean signals. Documented as
 * a heuristic (no source publishes a number) so the UI can show a bar
 * without claiming false authority. Weights:
 *   - valid TLD: 15
 *   - domain exists: 25
 *   - has MX: 30
 *   - syntax valid: 15
 *   - not role: 5
 *   - not alias: 5
 *   - not disposable: 5  (large penalty when flagged)
 */
function deriveVerificationScore(v: {
  validTld: boolean;
  domainExists: boolean;
  hasMx: boolean;
  syntaxValid: boolean;
  isRole: boolean;
  isAlias: boolean;
  isDisposable: boolean;
}): number {
  let s = 0;
  if (v.validTld) s += 15;
  if (v.domainExists) s += 25;
  if (v.hasMx) s += 30;
  if (v.syntaxValid) s += 15;
  if (!v.isRole) s += 5;
  if (!v.isAlias) s += 5;
  if (!v.isDisposable) s += 5;
  return s;
}

/**
 * Run both free verifiers in parallel and merge into one verdict. Always
 * returns an object — when BOTH sources fail we still return a record
 * with all booleans false and a status of 'unknown', so the UI can
 * surface "verifier unreachable" rather than failing silently.
 */
async function queryEmailVerification(email: string): Promise<EmailVerification> {
  const [throwaway, rapid] = await Promise.all([queryThrowaway(email), queryRapid(email)]);
  const validTld = Boolean(throwaway?.valid_tld);
  const hasMx = Boolean(throwaway?.has_mx) || Boolean(rapid?.validations?.mx_records);
  const isDisposable = Boolean(throwaway?.disposable) || Boolean(rapid?.is_disposable);
  const syntaxValid = Boolean(rapid?.validations?.syntax);
  const domainExists = Boolean(rapid?.validations?.domain_exists);
  const isRole = Boolean(rapid?.is_role_account);
  const isAlias = Boolean(rapid?.is_alias);

  // Headline status — false on the "must-have" signals is undeliverable;
  // any soft red flag (role, alias) drops to risky; clean baseline is
  // deliverable. If we got nothing from either source, unknown.
  const noSourceData = !throwaway && !rapid;
  const status: EmailVerification['status'] = noSourceData
    ? 'unknown'
    : isDisposable || !hasMx || !validTld || !syntaxValid || !domainExists
      ? 'undeliverable'
      : isRole || isAlias
        ? 'risky'
        : 'deliverable';

  return {
    status,
    score: deriveVerificationScore({ validTld, hasMx, syntaxValid, domainExists, isRole, isAlias, isDisposable }),
    isDisposable,
    hasMx,
    validTld,
    domainExists,
    syntaxValid,
    isRole,
    isAlias,
    sources: { throwaway: throwaway != null, rapid: rapid != null },
  };
}

async function queryXonDomain(domain: string): Promise<BreachDomainEntry[]> {
  const upstream = await fetch(`${XON_BASE}/breaches?domain=${encodeURIComponent(domain)}`, {
    headers: { 'user-agent': UA, accept: 'application/json' },
    signal: AbortSignal.timeout(8000),
  });
  if (!upstream.ok) return [];
  const data = (await upstream.json()) as XonDomainResponse;
  const raw = data?.exposedBreaches ?? [];
  const filtered = raw.filter((b) => !b.domain || b.domain === domain);
  return (filtered.length > 0 ? filtered : raw).map((b) => ({
    name: b.breachID,
    domain: b.domain || undefined,
    breach_date: b.breachedDate ? b.breachedDate.slice(0, 10) : undefined,
    pwn_count: b.exposedRecords ?? undefined,
    description: b.exposureDescription || undefined,
    logo: b.logo || undefined,
    source: 'xposedornot' as const,
  }));
}

async function queryLcDomain(domain: string): Promise<BreachDomainEntry[]> {
  const upstream = await fetch(`${LEAKCHECK_BASE}?check=${encodeURIComponent(domain)}`, {
    headers: { 'user-agent': UA, accept: 'application/json' },
    signal: AbortSignal.timeout(8000),
  });
  if (!upstream.ok) return [];
  const data = (await upstream.json()) as LeakCheckResponse;
  if (!data.success || data.error === 'Not found' || !data.sources) return [];
  return data.sources.map((s) => ({
    name: s.name,
    breach_date: s.date || undefined,
    source: 'leakcheck' as const,
  }));
}

// ─── handlers ─────────────────────────────────────────────────────────────────

/**
 * Pwned Password k-anonymity proxy.
 *
 * Takes a 5-hex-character prefix of a SHA-1 password hash, queries the HIBP
 * Pwned Passwords range endpoint with `Add-Padding: true` so response sizes
 * can't leak whether a specific suffix matched, and returns the upstream
 * text/plain body unchanged.
 *
 * The user's password never reaches this Worker — only the first 5 chars of
 * its SHA-1 hash. Hashing happens in the browser.
 *
 * Free, no auth required by HIBP.
 */
export async function breachRangeHandler(c: Context<{ Bindings: Env }>): Promise<Response> {
  const prefix = c.req.query('prefix');
  if (!prefix) {
    return respondError(c, 'missing_param', 'prefix parameter is required', 400);
  }
  if (!PREFIX_RE.test(prefix)) {
    return respondError(c, 'invalid_prefix', 'prefix must be 5 hex characters', 400);
  }

  try {
    const upstream = await fetch(`${HIBP_RANGE}/${prefix.toUpperCase()}`, {
      headers: {
        'user-agent': UA,
        'Add-Padding': 'true',
        accept: 'text/plain',
      },
      signal: AbortSignal.timeout(8000),
    });

    if (!upstream.ok) {
      return respondError(c, `upstream_${upstream.status}`, 'HIBP upstream returned an error', 502);
    }

    const body = await upstream.text();
    return new Response(body, {
      status: 200,
      headers: {
        'content-type': 'text/plain; charset=utf-8',
        'Cache-Control': 'public, max-age=3600',
      },
    });
  } catch (_catchErr) {
    logError('handler failed', _catchErr);
    return respondError(c, 'upstream_error', 'HIBP upstream request failed', 502);
  }
}

/**
 * Email breach lookup.
 *
 * Queries XposedOrNot and LeakCheck in parallel and combines results
 * with per-breach source attribution.
 */
export async function breachEmailHandler(c: Context<{ Bindings: Env }>): Promise<Response> {
  const email = c.req.query('email');
  if (!email) {
    return respondError(c, 'missing_param', 'email parameter is required', 400);
  }
  if (!EMAIL_RE.test(email)) {
    return respondError(c, 'invalid_email', 'email must be a valid address', 400);
  }

  const sources = await Promise.allSettled([
    queryXonEmail(email),
    queryLcEmail(email),
    queryLeakIx(email),
    queryProxyNova(email),
    queryHudsonRockEmail(email),
    queryProjectDiscovery(email),
    queryBreachVipEmail(email),
  ]);
  const sourceNames: BreachSource[] = [
    'xposedornot',
    'leakcheck',
    'leakix',
    'proxynova',
    'hudsonrock',
    'projectdiscovery',
    'breachvip',
  ];

  // Primary upstreams (XposedOrNot, LeakCheck) carry the actual breach
  // payloads; the rest are metadata-only / fallback. If BOTH primaries
  // rejected, treat it as an upstream outage and 502 — otherwise clients
  // would see a confusing "found: false" with no indication that the
  // breach DBs were unreachable.
  const primaryRejected = sources[0]?.status === 'rejected' && sources[1]?.status === 'rejected';
  if (primaryRejected) {
    return respondError(c, 'breach_upstreams_unavailable', 'primary breach upstreams unavailable', 502);
  }

  const breaches: BreachEntry[] = [];
  const sourcesQueried: string[] = [];
  for (let i = 0; i < sources.length; i++) {
    const s = sources[i];
    const name = sourceNames[i];
    if (s && s.status === 'fulfilled') {
      const val = (s as PromiseFulfilledResult<BreachEntry[]>).value;
      if (val.length > 0) breaches.push(...val);
      if (name) sourcesQueried.push(name);
    }
  }

  const resp: BreachEmailResponse = {
    email,
    found: breaches.length > 0,
    source: breaches[0]?.source ?? '',
    sources_queried: sourcesQueried,
    breach_count: breaches.length,
    breaches,
    verification: await queryEmailVerification(email),
  };
  return c.json(resp, 200, { 'Cache-Control': 'public, max-age=3600' });
}

/**
 * Domain breach lookup.
 *
 * Queries XposedOrNot and LeakCheck in parallel and combines results
 * with per-breach source attribution.
 */
export async function breachDomainHandler(c: Context<{ Bindings: Env }>): Promise<Response> {
  const domain = c.req.query('domain');
  if (!domain) {
    return respondError(c, 'missing_param', 'domain parameter is required', 400);
  }
  if (!DOMAIN_RE.test(domain)) {
    return respondError(c, 'invalid_domain', 'domain must be a valid hostname', 400);
  }

  const sources = await Promise.allSettled([
    queryXonDomain(domain),
    queryLcDomain(domain),
    queryLeakIx(domain),
    queryHudsonRockDomain(domain),
    queryProjectDiscoveryDomain(domain),
    queryBreachVipDomain(domain),
  ]);
  const sourceNames: BreachSource[] = [
    'xposedornot',
    'leakcheck',
    'leakix',
    'hudsonrock',
    'projectdiscovery',
    'breachvip',
  ];

  // See breachEmailHandler — 502 when both primary upstreams reject.
  const primaryRejected = sources[0]?.status === 'rejected' && sources[1]?.status === 'rejected';
  if (primaryRejected) {
    return respondError(c, 'breach_upstreams_unavailable', 'primary breach upstreams unavailable', 502);
  }

  const breaches: BreachDomainEntry[] = [];
  const sourcesQueried: string[] = [];
  for (let i = 0; i < sources.length; i++) {
    const s = sources[i];
    const name = sourceNames[i];
    if (s && s.status === 'fulfilled') {
      const val = (s as PromiseFulfilledResult<BreachDomainEntry[]>).value;
      if (val.length > 0) breaches.push(...val);
      if (name) sourcesQueried.push(name);
    }
  }

  const resp: BreachDomainResponse = {
    domain,
    found: breaches.length > 0,
    source: breaches[0]?.source ?? '',
    sources_queried: sourcesQueried,
    breach_count: breaches.length,
    breaches,
  };
  return c.json(resp, 200, { 'Cache-Control': 'public, max-age=3600' });
}
