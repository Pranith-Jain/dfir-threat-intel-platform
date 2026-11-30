import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { logStartupValidation } from './bindings';

describe('logStartupValidation', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-01-01T00:00:00Z'));
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('debounces the ALLOW_DEV_ORIGINS security warning across requests', () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const env = {
      ALLOW_DEV_ORIGINS: 'true',
      SITE_URL: 'https://example.com',
      BRIEFINGS_DB: {},
      KV_CACHE: {},
      CASE_STUDIES: {},
      ASSETS: {},
    };

    logStartupValidation(env);
    expect(spy).toHaveBeenCalledTimes(1);
    expect(spy.mock.calls[0]?.[0]).toContain('security_config_warning');

    // Same isolate, next request: no per-request log flood.
    logStartupValidation(env);
    expect(spy).toHaveBeenCalledTimes(1);

    // Past the debounce window: loud again.
    vi.setSystemTime(new Date('2026-01-01T00:01:01Z'));
    logStartupValidation(env);
    expect(spy).toHaveBeenCalledTimes(2);
  });
});
