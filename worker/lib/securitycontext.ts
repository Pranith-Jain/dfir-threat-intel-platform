/**
 * SecurityContext client — keyless REST access to api.securitycontext.com.
 *
 * REA verified the service: https://mcp.securitycontext.com exposes three MCP
 * tools (get_security_context / search_security_context /
 * create_security_context) over Streamable HTTP with no key, and
 * https://api.securitycontext.com is the same data as read-only JSON with
 * `POST /v1/scans`. 60 requests/60s per client address; 429 carries
 * Retry-After. We use the REST surface because it is cacheable and exposes
 * the full filter/sort/facet vocabulary.
 *
 * L1 is a small in-process LRU so repeated identical calls in one isolate are
 * free. The API routes add L2 kvBackedGet/Put (Cache API + KV/Upstash) so the
 * allowance is shared across colos.
 *
 * No key is required. Do not invent one — upstream advertises a paid Neo tier
 * for higher limits, but this client stays on the free anonymous allowance.
 */

export const SECURITY_CONTEXT_BASE = 'https://api.securitycontext.com';
const FETCH_TIMEOUT_MS = 12_000;
const CACHE_TTL_MS = 5 * 60 * 1000;
const CACHE_MAX = 120;

export type SecurityContextEndpoint =
  | 'index'
  | 'tools'
  | 'guide'
  | 'repositories'
  | 'repository'
  | 'organizations'
  | 'organization'
  | 'packages'
  | 'package'
  | 'libraries'
  | 'library'
  | 'products'
  | 'productVersion'
  | 'cves'
  | 'cve'
  | 'stack'
  | 'securityFixes'
  | 'fixResearch'
  | 'feed'
  | 'healthz'
  | 'scan';

export interface SecurityContextArgs {
  /** owner/name, org, ecosystem/name, vendor/product, CVE id, etc. */
  value?: string;
  /** Second path segment for product versions (owner/name style). */
  value2?: string;
  /** Version for /v1/products/{vendor}/{product}/versions/{version}. */
  version?: string;
  /** Query parameters — passed through verbatim (filters, sort, cursor, limit…). */
  params?: Record<string, string | number | boolean | undefined | null>;
  /** POST body for /v1/stack (packages[]) and /v1/scans (repository). */
  body?: unknown;
}

export class SecurityContextError extends Error {
  constructor(
    message: string,
    public readonly status: number,
    public readonly retryAfter: string | null = null
  ) {
    super(message);
    this.name = 'SecurityContextError';
  }
}

/**
 * Allow only literal unreserved/sub-delim path characters. Percent encodings
 * are rejected on purpose: `%2F` would decode to a slash and turn a user
 * argument into an extra path segment (SSRF / endpoint escape).
 */
function safeSegment(value: string): string {
  if (!value || !/^[A-Za-z0-9._~:@!$&'()*+,;-]+$/.test(value) || value === '.' || value === '..') {
    throw new SecurityContextError(`invalid path segment: ${value.slice(0, 80)}`, 400);
  }
  return value;
}

function buildPath(
  endpoint: SecurityContextEndpoint,
  args: SecurityContextArgs
): { path: string; method: 'GET' | 'POST' } {
  switch (endpoint) {
    case 'index':
      return { path: '/v1/index', method: 'GET' };
    case 'tools':
      return { path: '/v1/tools', method: 'GET' };
    case 'guide':
      return { path: '/v1/guide', method: 'GET' };
    case 'healthz':
      return { path: '/healthz', method: 'GET' };
    case 'repositories':
      return { path: '/v1/repositories', method: 'GET' };
    case 'repository': {
      const v = safeSegment(args.value ?? '');
      const [owner, name, ...extra] = v.split('/');
      if (!owner || !name || extra.length) throw new SecurityContextError('repository must be "owner/name"', 400);
      return { path: `/v1/repositories/${safeSegment(owner)}/${safeSegment(name)}`, method: 'GET' };
    }
    case 'organizations':
      return { path: '/v1/organizations', method: 'GET' };
    case 'organization':
      return { path: `/v1/organizations/${safeSegment(args.value ?? '')}`, method: 'GET' };
    case 'packages':
      return { path: '/v1/packages', method: 'GET' };
    case 'package': {
      const v = args.value ?? '';
      const slash = v.indexOf('/');
      if (slash <= 0 || slash === v.length - 1) throw new SecurityContextError('package must be "ecosystem/name"', 400);
      // Scoped npm names may contain a second slash — encode each segment.
      const parts = v.split('/').map(safeSegment);
      return { path: `/v1/packages/${parts.join('/')}`, method: 'GET' };
    }
    case 'libraries':
      return { path: '/v1/libraries', method: 'GET' };
    case 'library':
      return { path: `/v1/libraries/${safeSegment(args.value ?? '')}`, method: 'GET' };
    case 'products':
      return { path: '/v1/products', method: 'GET' };
    case 'productVersion': {
      const v = args.value ?? '';
      const [vendor, product, ...extra] = v.split('/');
      if (!vendor || !product || extra.length) throw new SecurityContextError('product must be "vendor/product"', 400);
      return {
        path: `/v1/products/${safeSegment(vendor)}/${safeSegment(product)}/versions/${safeSegment(args.version ?? '')}`,
        method: 'GET',
      };
    }
    case 'cves':
      return { path: '/v1/cves', method: 'GET' };
    case 'cve': {
      const v = safeSegment(args.value ?? '').toUpperCase();
      if (!/^CVE-\d{4}-\d{4,}$/.test(v)) throw new SecurityContextError('invalid CVE id', 400);
      return { path: `/v1/cves/${v}`, method: 'GET' };
    }
    case 'stack':
      return args.body ? { path: '/v1/stack', method: 'POST' } : { path: '/v1/stack', method: 'GET' };
    case 'securityFixes':
      return { path: '/v1/security-fixes', method: 'GET' };
    case 'fixResearch':
      return { path: '/v1/security-fixes/research', method: 'GET' };
    case 'feed':
      return { path: '/v1/feed', method: 'GET' };
    case 'scan':
      return { path: '/v1/scans', method: 'POST' };
  }
}

type CacheEntry = { value: unknown; at: number };
const memory = new Map<string, CacheEntry>();
let hits = 0;
let misses = 0;

function cacheGet(key: string): { hit: boolean; value?: unknown } {
  const entry = memory.get(key);
  if (!entry) {
    misses++;
    return { hit: false };
  }
  if (Date.now() - entry.at > CACHE_TTL_MS) {
    memory.delete(key);
    misses++;
    return { hit: false };
  }
  hits++;
  return { hit: true, value: entry.value };
}

function cacheSet(key: string, value: unknown): void {
  memory.delete(key);
  memory.set(key, { value, at: Date.now() });
  while (memory.size > CACHE_MAX) {
    const oldest = memory.keys().next();
    if (oldest.done) break;
    memory.delete(oldest.value);
  }
}

export interface SecurityContextResult<T = unknown> {
  data: T;
  endpoint: SecurityContextEndpoint;
  url: string;
  cached: boolean;
  fetchedAt: string;
}

/**
 * Query one SecurityContext endpoint. Pure fetch + parse + L1 cache; no
 * bindings required, so it works in the Worker MCP tools and the API routes.
 */
export async function securityContextQuery<T = unknown>(
  endpoint: SecurityContextEndpoint,
  args: SecurityContextArgs = {},
  opts: { bypassCache?: boolean } = {}
): Promise<SecurityContextResult<T>> {
  const { path, method } = buildPath(endpoint, args);
  const url = new URL(path, SECURITY_CONTEXT_BASE);
  if (args.params) {
    for (const [key, value] of Object.entries(args.params)) {
      if (value === undefined || value === null || value === '') continue;
      url.searchParams.set(key, String(value));
    }
  }
  if (endpoint === 'feed' && !url.searchParams.has('format')) url.searchParams.set('format', 'json');

  const body = args.body !== undefined ? JSON.stringify(args.body) : undefined;
  const cacheKey = `${method} ${url.toString()}${body ? `\n${body}` : ''}`;
  if (!opts.bypassCache && method === 'GET') {
    const hit = cacheGet(cacheKey);
    if (hit.hit)
      return { data: hit.value as T, endpoint, url: url.toString(), cached: true, fetchedAt: new Date().toISOString() };
  }

  const res = await fetch(url.toString(), {
    method,
    headers: {
      Accept: 'application/json',
      'User-Agent': 'pranithjain.qzz.io DFIR toolkit (SecurityContext, read-only)',
      ...(body ? { 'Content-Type': 'application/json' } : {}),
    },
    body,
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    cf: { cacheTtlByStatus: { '200-299': 300, '400-599': 0 }, cacheEverything: true } as Record<string, unknown>,
  } as RequestInit);

  if (!res.ok) {
    const retryAfter = res.headers.get('retry-after');
    if (res.status === 429) {
      throw new SecurityContextError('SecurityContext rate limit reached (60 req/min by IP)', 429, retryAfter);
    }
    throw new SecurityContextError(`SecurityContext ${method} ${path}: HTTP ${res.status}`, res.status, retryAfter);
  }
  const text = await res.text();
  let data: unknown;
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    throw new SecurityContextError('SecurityContext returned non-JSON (likely an HTML challenge)', 502);
  }
  if (method === 'GET') cacheSet(cacheKey, data);
  return { data: data as T, endpoint, url: url.toString(), cached: false, fetchedAt: new Date().toISOString() };
}

export function securityContextCacheStats(): {
  entries: number;
  hits: number;
  misses: number;
  base: string;
  note: string;
} {
  return {
    entries: memory.size,
    hits,
    misses,
    base: SECURITY_CONTEXT_BASE,
    note: 'Keyless. 60 req/60s per client IP. L1 per isolate; API routes add shared L2 caching.',
  };
}

export function _resetSecurityContextCacheForTests(): void {
  memory.clear();
  hits = 0;
  misses = 0;
}
