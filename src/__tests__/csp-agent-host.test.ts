import { describe, it, expect } from 'vitest';
import { cspHeader } from '../../worker/csp';

/**
 * The investigator DO streams live steps over `wss://<current host>`.
 * Tool hosts are separate origins, so the CSP must derive the WS source
 * from the response origin — otherwise the socket is silently blocked.
 */
describe('agent host WebSocket CSP', () => {
  it('allows WSS on the agent tool host as well as the apex', () => {
    const csp = cspHeader(undefined, 'https://agent.pranithjain.qzz.io');
    expect(csp).toContain('wss://agent.pranithjain.qzz.io');
    expect(csp).toContain('wss://pranithjain.qzz.io');
  });

  it('allows WSS on the agent host for HTML responses with a nonce', () => {
    const csp = cspHeader('test-nonce', 'https://agent.pranithjain.qzz.io');
    expect(csp).toContain("script-src https://agent.pranithjain.qzz.io 'nonce-test-nonce'");
    expect(csp).toContain('wss://agent.pranithjain.qzz.io');
  });

  it('keeps the apex as the default WS source', () => {
    const csp = cspHeader();
    expect(csp).toContain('wss://pranithjain.qzz.io');
    expect(csp).not.toContain('wss://undefined');
  });
});

/**
 * The Turnstile bot gate loads its widget from challenges.cloudflare.com on
 * gated writes (see src/lib/turnstile.ts). The HTML CSP must allow the script,
 * its iframe, and its connections — without these the widget is CSP-blocked
 * and every gated write fails with "turnstile script failed to load".
 */
describe('Turnstile CSP allowances', () => {
  it('allows the Turnstile script, frame, and connections on HTML responses', () => {
    const csp = cspHeader('test-nonce');
    const scriptSrc = csp.match(/script-src ([^;]+)/)?.[1] ?? '';
    const connectSrc = csp.match(/connect-src ([^;]+)/)?.[1] ?? '';
    expect(scriptSrc).toContain('https://challenges.cloudflare.com');
    expect(connectSrc).toContain('https://challenges.cloudflare.com');
    expect(csp).toContain('frame-src https://challenges.cloudflare.com');
  });

  it('keeps API responses free of widget allowances (frame-src none)', () => {
    const csp = cspHeader();
    expect(csp).toContain("frame-src 'none'");
    const scriptSrc = csp.match(/script-src ([^;]+)/)?.[1] ?? '';
    expect(scriptSrc).not.toContain('challenges.cloudflare.com');
  });
});
