import type { Context } from 'hono';
import { env as testEnv } from 'cloudflare:test';
import { describe, it, expect } from 'vitest';
import type { Env } from '../../src/env';
import { noveltyBatchHandler } from '../../src/routes/novelty';
import { withTestApiKey } from '../test-helpers';

/**
 * Guards the Free-plan 50-subrequest budget on bulk endpoints. Each item in
 * these batches fans out to a KV/Cache-API or upstream request, so the caps
 * must stay bounded. These tests assert the reject-before-fan-out boundary.
 */
describe('bulk endpoint subrequest caps', () => {
  // novelty/batch is admin-token gated and the test env has no ADMIN_TOKEN;
  // call the handler directly so this file measures the cap, not the gate.
  function noveltyCtx(texts: string[]): Context<{ Bindings: Env }> {
    return {
      req: { json: async () => ({ texts }) },
      env: testEnv as Env,
      json: (body: unknown, status?: number) =>
        new Response(JSON.stringify(body), { status: status ?? 200, headers: { 'content-type': 'application/json' } }),
    } as unknown as Context<{ Bindings: Env }>;
  }

  it('rejects a novelty batch above 20 texts', async () => {
    const texts = Array.from({ length: 21 }, (_, i) => `novelty-probe-${i}`);
    const r = await noveltyBatchHandler(noveltyCtx(texts));
    expect(r.status).toBe(400);
  });

  it('accepts a novelty batch at the 20-text boundary', async () => {
    const texts = Array.from({ length: 20 }, (_, i) => `novelty-boundary-${i}`);
    const r = await noveltyBatchHandler(noveltyCtx(texts));
    expect(r.status).toBe(200);
  });

  it('rejects more than 25 IOCs before any upstream fan-out', async () => {
    const fetchAuthed = await withTestApiKey();
    const iocs = Array.from({ length: 26 }, (_, i) => `198.51.100.${i + 1}`);
    const r = await fetchAuthed('https://x/api/v1/copilot/bulk-ioc', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ iocs }),
    });
    expect(r.status).toBe(400);
    const body = (await r.json()) as { message: string };
    expect(body.message).toContain('max 25 IOCs');
  });

  it('rejects more than 24 Destroylist domains before any bucket fan-out', async () => {
    const fetchAuthed = await withTestApiKey();
    const domains = Array.from({ length: 25 }, (_, i) => `bulk-probe-${i}.example`);
    const r = await fetchAuthed('https://x/api/v1/threat-intel/destroylist/check', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ domains }),
    });
    expect(r.status).toBe(400);
    const body = (await r.json()) as { message: string };
    expect(body.message).toContain('max 24 domains');
  });
});
