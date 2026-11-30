/**
 * Tests for the keyless SecurityContext REST client.
 * Run: npx vitest run worker/lib/securitycontext.test.ts
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import {
  securityContextQuery,
  securityContextCacheStats,
  SecurityContextError,
  _resetSecurityContextCacheForTests,
} from './securitycontext';

function stubFetch(status = 200, body: unknown = { ok: true }, headers: Record<string, string> = {}) {
  const calls: Array<{ url: string; init?: RequestInit }> = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
      calls.push({ url: String(url), init });
      return new Response(typeof body === 'string' ? body : JSON.stringify(body), {
        status,
        headers: { 'content-type': 'application/json', ...headers },
      });
    })
  );
  return calls;
}

describe('securitycontext client', () => {
  beforeEach(() => _resetSecurityContextCacheForTests());
  afterEach(() => vi.unstubAllGlobals());

  it('builds a list URL with filters and reports a live fetch', async () => {
    const calls = stubFetch(200, { items: [], total: 0 });
    const res = await securityContextQuery('repositories', { params: { severity: 'critical', limit: 5 } });
    expect(res.url).toContain('/v1/repositories?severity=critical&limit=5');
    expect(res.cached).toBe(false);
    expect(calls).toHaveLength(1);
  });

  it('caches repeated GETs in-process', async () => {
    const calls = stubFetch(200, { items: [] });
    await securityContextQuery('cve', { value: 'CVE-2021-44228' });
    const second = await securityContextQuery('cve', { value: 'CVE-2021-44228' });
    expect(second.cached).toBe(true);
    expect(calls).toHaveLength(1);
    expect(securityContextCacheStats().hits).toBe(1);
  });

  it('uppercases and validates CVE ids', async () => {
    const calls = stubFetch();
    await securityContextQuery('cve', { value: 'cve-2021-44228' });
    expect(calls[0]!.url).toContain('/v1/cves/CVE-2021-44228');
    await expect(securityContextQuery('cve', { value: 'not-a-cve' })).rejects.toThrow(SecurityContextError);
  });

  it('rejects path traversal in user-supplied segments', async () => {
    await expect(securityContextQuery('organization', { value: '..%2Fadmin' })).rejects.toThrow(/invalid path segment/);
    await expect(securityContextQuery('repository', { value: 'onlyowner' })).rejects.toThrow(/owner\/name/);
  });

  it('relays 429 with Retry-After and never caches it', async () => {
    stubFetch(429, { error: 'rate_limited' }, { 'retry-after': '42' });
    await expect(securityContextQuery('index')).rejects.toMatchObject({ status: 429, retryAfter: '42' });
    expect(securityContextCacheStats().entries).toBe(0);
  });

  it('POSTs a stack check and does not cache it', async () => {
    const calls = stubFetch(200, { summary: {} });
    await securityContextQuery('stack', { body: { packages: ['npm/lodash@4.17.20'] } });
    expect(calls[0]!.init?.method).toBe('POST');
    expect(String(calls[0]!.init?.body)).toContain('npm/lodash');
    expect(securityContextCacheStats().entries).toBe(0);
  });

  it('adds format=json to the feed and keeps scoped npm names', async () => {
    const calls = stubFetch(200, { items: [] });
    await securityContextQuery('feed');
    await securityContextQuery('package', { value: '@scope/pkg' });
    expect(calls[0]!.url).toContain('format=json');
    expect(calls[1]!.url).toContain('/v1/packages/@scope/pkg');
  });
});
