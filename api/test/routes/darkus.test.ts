/** Route tests for the Darkus workbench (live proxy guards + local reports). */
import { describe, it, expect, vi, afterEach } from 'vitest';
import { Hono } from 'hono';
import type { Env } from '../../src/env';
import { darkusRouter } from '../../src/routes/darkus';
import { md5Hex } from '../../src/lib/darkus';

function env(): Env {
  return {} as unknown as Env;
}

function app(): Hono<{ Bindings: Env }> {
  const a = new Hono<{ Bindings: Env }>();
  a.route('/api/v1', darkusRouter);
  return a;
}

const post = (path: string, body: unknown) =>
  app().request(
    path,
    { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) },
    env()
  );

describe('Darkus routes', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('serves the engine catalog with the Tor boundary', async () => {
    const res = await app().request('/api/v1/darkus/engines', {}, env());
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      engines: Array<{ id: string; requiresTor: boolean }>;
      stats: { live: number };
    };
    expect(body.engines).toHaveLength(4);
    expect(body.stats.live).toBe(1);
  });

  it('returns liveOnly deep links for onion engines without calling fetch', async () => {
    const fetchMock = vi.fn(async () => new Response('', { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);
    const res = await post('/api/v1/darkus/search', { engine: 'torch', query: 'ransomware' });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { liveOnly: boolean; deepLink: string };
    expect(body.liveOnly).toBe(true);
    expect(body.deepLink).toContain('ransomware');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('validates search inputs', async () => {
    expect((await post('/api/v1/darkus/search', { engine: 'nope', query: 'x' })).status).toBe(400);
    expect((await post('/api/v1/darkus/search', { engine: 'ahmia', query: '' })).status).toBe(400);
    expect((await post('/api/v1/darkus/search', { engine: 'ahmia', query: 'x', days: '999' })).status).toBe(400);
  });

  it('proxies Ahmia clear-web search and parses results', async () => {
    const fetchMock = vi.fn(
      async (_input?: unknown) =>
        new Response(
          '<li class="result"><h4>Site</h4><a href="https://ahmia.fi/redirect_url=http://abc.onion">x</a><p>desc</p></li>',
          {
            status: 200,
          }
        )
    );
    vi.stubGlobal('fetch', fetchMock);
    const res = await post('/api/v1/darkus/search', { engine: 'ahmia', query: 'test', days: '7' });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { count: number; results: Array<{ url: string; md5: string }> };
    expect(body.count).toBe(1);
    expect(body.results[0]?.url).toBe('http://abc.onion');
    expect(body.results[0]?.md5).toBe(md5Hex('http://abc.onion'));
    expect(String(fetchMock.mock.calls[0]?.[0])).toContain('ahmia.fi/search/');
  });

  it('checks the Ahmia banned list by MD5 and reports unavailable upstreams honestly', async () => {
    const url = 'http://banned.onion/';
    const hash = md5Hex(url);
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response(`banned:\n${hash}\n`, { status: 200 }))
    );
    const listed = await post('/api/v1/darkus/blacklist', { url });
    expect(((await listed.json()) as { listed: boolean }).listed).toBe(true);

    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response('', { status: 503 }))
    );
    const unavailable = await post('/api/v1/darkus/blacklist', { url });
    const body = (await unavailable.json()) as { listed: null; unavailable: boolean };
    expect(body.listed).toBeNull();
    expect(body.unavailable).toBe(true);
    expect((await post('/api/v1/darkus/blacklist', { url: 'not a url' })).status).toBe(400);
  });

  it('serialises reports locally and validates inputs', async () => {
    const res = await post('/api/v1/darkus/report', {
      engineName: 'Ahmia',
      format: 'dk',
      results: [{ title: 'A', url: 'http://a.onion', description: 'd' }],
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { format: string; content: string };
    expect(body.format).toBe('dk');
    expect(atob(body.content)).toContain('Title: A');
    expect((await post('/api/v1/darkus/report', { format: 'exe', results: [] })).status).toBe(400);
  });
});
