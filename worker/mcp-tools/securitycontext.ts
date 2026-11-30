/**
 * MCP tools for SecurityContext (https://mcp.securitycontext.com /
 * https://api.securitycontext.com).
 *
 * Keyless, 60 req/min per client address. We use the REST surface through the
 * shared client (its per-isolate L1 cache absorbs repeats) and wrap upstream
 * results with untrustedToolResult — this is external content.
 */
import { z } from 'zod';
import type { McpToolHost } from './host';
import { untrustedToolResult } from './core';
import {
  securityContextQuery,
  securityContextCacheStats,
  SecurityContextError,
  type SecurityContextEndpoint,
  type SecurityContextArgs,
} from '../lib/securitycontext';

async function call(endpoint: SecurityContextEndpoint, args: SecurityContextArgs) {
  try {
    const res = await securityContextQuery(endpoint, args);
    return untrustedToolResult({
      upstream: res.url,
      cached: res.cached,
      fetchedAt: res.fetchedAt,
      data: res.data,
    });
  } catch (e) {
    const status = e instanceof SecurityContextError ? e.status : 0;
    const retryAfter = e instanceof SecurityContextError ? e.retryAfter : null;
    return untrustedToolResult({
      error: status === 429 ? 'securitycontext_rate_limited' : 'securitycontext_error',
      status,
      retry_after: retryAfter,
      message: e instanceof Error ? e.message : String(e),
      docs: 'https://securitycontext.com/docs#connect',
    });
  }
}

const OBJECT_TYPES = ['repository', 'cve', 'package', 'organization', 'library', 'product'] as const;

export function registerSecurityContextTools(h: McpToolHost): void {
  h.tools(
    'sc_index',
    'SecurityContext dataset index: provenance, scope, counts (repositories, packages, CVEs, advisories), finding totals, source freshness and what changed in the last 7 days. Call this first to orient before other sc_* tools.',
    { signal: z.enum(['all', 'high']).optional().describe('high = high-signal findings only (default all)') },
    async ({ signal }) => call('index', { params: signal ? { signal } : undefined })
  );

  h.tools(
    'sc_search',
    'Search SecurityContext repositories, CVEs, packages, libraries, products or organizations. Use the same filters as the REST lists (q, severity, finding, exploit, cve, package, organization, ecosystem, vendor, product, sort, limit, cursor). Paginate with the returned cursor.',
    {
      type: z
        .enum(['repositories', 'cves', 'packages', 'libraries', 'products', 'organizations'])
        .describe('Which entity list to search'),
      q: z.string().optional().describe('Keywords (CVEs: up to 5 keywords; products: vendor:product substring)'),
      severity: z.string().optional().describe('critical, high, medium, low, none (comma list, "-" prefix excludes)'),
      finding: z.string().optional().describe('known_exploited_runtime, active_secret_leak, malicious_package, …'),
      exploit: z.string().optional().describe('known_exploited, public_exploit, nuclei_template, ransomware, …'),
      cve: z.string().optional().describe('CVE id — repositories exposed through dependencies'),
      package: z.string().optional().describe('ecosystem/name[@version], e.g. npm/lodash'),
      organization: z.string().optional().describe('GitHub owner key'),
      ecosystem: z.string().optional().describe('npm, pypi, maven, …'),
      vendor: z.string().optional().describe('NVD vendor'),
      product: z.string().optional().describe('NVD product'),
      signal: z.enum(['all', 'high']).optional().describe('high-signal only'),
      sort: z.string().optional().describe('Sort field with optional :asc/:desc'),
      limit: z.number().int().min(1).max(100).optional().describe('Page size 1-100 (default 25)'),
      cursor: z.string().optional().describe('Opaque cursor from a previous response'),
    },
    async ({ type, ...rest }) => {
      const params: Record<string, string | number> = {};
      for (const [k, v] of Object.entries(rest)) if (v !== undefined) params[k] = v as string | number;
      return call(type, { params });
    }
  );

  h.tools(
    'sc_get',
    'Get one SecurityContext object: a repository (owner/name, its whole security report), CVE, package (ecosystem/name), organization, library or NVD product. Use sc_search first to discover exact keys.',
    {
      type: z.enum(OBJECT_TYPES).describe('Object kind'),
      value: z.string().describe('owner/name, CVE id, ecosystem/name, org, library name or vendor/product'),
      version: z.string().optional().describe('Product version, required when type=product'),
      include: z.string().optional().describe('Comma-separated extra sections (e.g. history)'),
    },
    async ({ type, value, version, include }) => {
      if (type === 'product') {
        if (!version)
          return untrustedToolResult({ error: 'version_required', hint: 'type=product needs a product version' });
        const parts = value.split('/');
        if (parts.length !== 2)
          return untrustedToolResult({ error: 'invalid_product', hint: 'value must be "vendor/product"' });
        return call('productVersion', { value, version });
      }
      const endpoint = type as SecurityContextEndpoint;
      try {
        const res = await securityContextQuery(endpoint, {
          value,
          params: include ? { include } : undefined,
        });
        return untrustedToolResult({ upstream: res.url, cached: res.cached, data: res.data });
      } catch (e) {
        return untrustedToolResult({
          error: e instanceof SecurityContextError ? 'securitycontext_error' : 'unexpected_error',
          message: e instanceof Error ? e.message : String(e),
        });
      }
    }
  );

  h.tools(
    'sc_stack',
    'Check a software stack: each package version receives an affected/clean/undetermined verdict with advisories, fixed versions, exploitation signals and how many indexed repositories run it. GET accepts up to 50 entries; POST up to 500.',
    {
      packages: z
        .array(z.string())
        .min(1)
        .max(50)
        .describe('ecosystem/name@version, purl, OS package purl or CPE — at most 50'),
    },
    async ({ packages }) => call('stack', { params: { p: packages.join(',') } })
  );

  h.tools(
    'sc_feed',
    'SecurityContext 30-day escalation feed: newly known exploited CVEs, first public exploits/nuclei templates, severity raises and NVD rejections. Filter by changed, severity, exploit, ecosystem, vendor or product.',
    {
      changed: z
        .string()
        .optional()
        .describe('Escalation type, e.g. known_exploited, public_exploit, raised_to_critical'),
      severity: z.string().optional(),
      ecosystem: z.string().optional(),
      vendor: z.string().optional(),
      product: z.string().optional(),
    },
    async (args) => {
      const params: Record<string, string> = {};
      for (const [k, v] of Object.entries(args)) if (v) params[k] = v as string;
      params.format = 'json';
      return call('feed', { params });
    }
  );

  h.tools(
    'sc_stats',
    'SecurityContext client stats: L1 cache entries/hits/misses, upstream base URL and the anonymous rate limit. Also reports the dataset index counts.',
    {},
    async () => {
      try {
        const res = await securityContextQuery('index');
        return untrustedToolResult({
          cache: securityContextCacheStats(),
          counts: (res.data as { counts?: unknown })?.counts ?? null,
          dataset: (res.data as { dataset?: unknown })?.dataset ?? null,
        });
      } catch (e) {
        return untrustedToolResult({
          cache: securityContextCacheStats(),
          error: e instanceof Error ? e.message : String(e),
        });
      }
    }
  );
}
