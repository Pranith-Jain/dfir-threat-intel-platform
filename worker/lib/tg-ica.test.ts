/**
 * Unit tests for the tg.i-c-a.su JSON parser + handle validation. Pure, no network.
 *   npx vitest run worker/lib/tg-ica.test.ts
 */

import { describe, it, expect } from 'vitest';
import { isValidIcaHandle, parseIcaJsonMessages } from './tg-ica';

describe('isValidIcaHandle', () => {
  it('accepts normal public handles', () => {
    expect(isValidIcaHandle('cvenotify')).toBe(true);
    expect(isValidIcaHandle('DWI_CVE_Alerts')).toBe(true);
    expect(isValidIcaHandle('breachdetect')).toBe(true);
  });
  it('rejects junk', () => {
    expect(isValidIcaHandle('')).toBe(false);
    expect(isValidIcaHandle('ab')).toBe(false);
    expect(isValidIcaHandle('a b c d e')).toBe(false);
    expect(isValidIcaHandle('../etc/passwd')).toBe(false);
    expect(isValidIcaHandle('x'.repeat(33))).toBe(false);
  });
});

describe('parseIcaJsonMessages', () => {
  const now = Math.floor(Date.now() / 1000);

  it('maps text posts to permalinks, stripping telegram markup', () => {
    const out = parseIcaJsonMessages(
      {
        messages: [
          {
            id: 514066,
            date: now - 600,
            message: '🚨 <a href="https://example.com">CVE-2026-150621</a> disclosed &amp; patched.',
            views: 57,
          },
        ],
      },
      'cvenotify'
    );
    expect(out).toHaveLength(1);
    expect(out[0]!.permalink).toBe('https://t.me/cvenotify/514066');
    expect(out[0]!.text).toBe('🚨 CVE-2026-150621 disclosed & patched.');
    expect(out[0]!.views).toBe(57);
    expect(Number.isNaN(Date.parse(out[0]!.datetime))).toBe(false);
  });

  it('drops media-only (empty text) and malformed messages; tolerates garbage', () => {
    const out = parseIcaJsonMessages(
      {
        messages: [
          { id: 1, date: now, message: '' },
          { id: 2, date: now, message: '   ' },
          { id: 'nope', date: now, message: 'bad id' },
          { id: 3, message: 'no date' },
          null,
          42,
          { id: 4, date: now - 60, message: 'Real post with enough text.' },
        ],
      },
      'cvenotify'
    );
    expect(out).toHaveLength(1);
    expect(out[0]!.id).toBe(4);
    expect(parseIcaJsonMessages(null, 'cvenotify')).toEqual([]);
    expect(parseIcaJsonMessages({ messages: 'nope' }, 'cvenotify')).toEqual([]);
  });
});
