/**
 * Unit tests for the tg.i-c-a.su RSS bridge (URL template + parser).
 *
 * Regression coverage for two live-verified bugs (2026-12-13):
 *  1. The bridge URL used /rss/channel/<handle>, which returns a generic
 *     "Master Channel" sample feed — never the requested channel. The
 *     documented path is /rss/<handle>.
 *  2. The parser stripped tags before unescaping XML entities, so the
 *     bridge's escaped HTML (&lt;br/&gt;&lt;a…&gt;) leaked raw markup into
 *     post text.
 *
 * Pure functions, no network.
 *   npx vitest run test/routes/telegram-rss-bridge.test.ts
 */

import { describe, it, expect } from 'vitest';
import { RSS_BRIDGES, parseRssToMessages } from '../../src/routes/telegram-feed';

describe('RSS_BRIDGES', () => {
  it('uses the documented tg.i-c-a.su /rss/<handle> path as the first bridge', () => {
    const url = RSS_BRIDGES[0]!('cvenotify');
    expect(url).toBe('https://tg.i-c-a.su/rss/cvenotify?limit=25');
    expect(url).not.toContain('/rss/channel/');
  });

  it('url-encodes handles', () => {
    expect(RSS_BRIDGES[0]!('a b')).toContain('/rss/a%20b');
  });
});

// Shape captured from the live https://tg.i-c-a.su/rss/cvenotify feed.
const SAMPLE_FEED = `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>CVE Notify</title>
<item>
  <title>[Media] 🚨 CVE-2026-150621</title>
  <description>&lt;br/&gt;🚨 &lt;a href="https://github.com/example/K7/"&gt;CVE-2026-150621&lt;/a&gt;&lt;br&gt;A serious vulnerability was determined &amp; disclosed.&lt;br&gt;&lt;img src="https://tg.i-c-a.su/media/cvenotify/514066/preview/thumb.jpeg"/&gt;</description>
  <pubDate>${new Date().toUTCString()}</pubDate>
  <link>https://t.me/cvenotify/514066</link>
</item>
</channel></rss>`;

describe('parseRssToMessages', () => {
  it('unescapes tg.i-c-a.su escaped HTML before stripping tags (no raw markup in text)', () => {
    const msgs = parseRssToMessages(SAMPLE_FEED);
    expect(msgs).toHaveLength(1);
    expect(msgs[0]!.permalink).toBe('https://t.me/cvenotify/514066');
    expect(msgs[0]!.text).toContain('CVE-2026-150621');
    expect(msgs[0]!.text).toContain('A serious vulnerability was determined & disclosed.');
    expect(msgs[0]!.text).not.toContain('<br');
    expect(msgs[0]!.text).not.toContain('<a href');
    expect(msgs[0]!.text).not.toContain('&lt;');
    expect(msgs[0]!.text).not.toContain('<img');
    expect(Number.isNaN(Date.parse(msgs[0]!.datetime))).toBe(false);
  });

  it('drops items older than the 30-day window and tolerates garbage input', () => {
    // Regex-replace the pubDate element: string-replacing a fresh
    // toUTCString() misses whenever a second boundary passes between
    // SAMPLE_FEED construction (module load) and this test body.
    const oldDate = new Date(Date.now() - 90 * 86_400_000).toUTCString();
    const old = SAMPLE_FEED.replace(/<pubDate>.*?<\/pubDate>/, `<pubDate>${oldDate}</pubDate>`);
    expect(parseRssToMessages(old)).toHaveLength(0);
    expect(parseRssToMessages('')).toEqual([]);
    expect(parseRssToMessages('<rss><channel></channel></rss>')).toEqual([]);
  });
});
