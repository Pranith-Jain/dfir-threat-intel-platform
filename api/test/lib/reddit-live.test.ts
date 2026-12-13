import { describe, expect, it } from 'vitest';
import { arcticShiftSearchUrl, arcticShiftToItems, LIVE_SUBS } from '../../src/lib/reddit-live';

const SPEC = LIVE_SUBS[0]!;

function row(overrides: Record<string, unknown> = {}) {
  return {
    title: 'Live advisory',
    permalink: '/r/cybersecurity/comments/abc/live_advisory/',
    created_utc: Math.floor(Date.now() / 1000) - 600,
    author: 'researcher',
    selftext: 'Body text.',
    ...overrides,
  };
}

describe('arcticShiftToItems', () => {
  it('maps a live archive post into the shared feed shape', () => {
    const out = arcticShiftToItems({ data: [row()] }, SPEC);
    expect(out).toHaveLength(1);
    expect(out[0]!.sub).toBe('cybersecurity');
    expect(out[0]!.link).toBe('https://www.reddit.com/r/cybersecurity/comments/abc/live_advisory/');
    expect(out[0]!.author).toBe('researcher');
    expect(out[0]!.text).toBe('Body text.');
    expect(Number.isNaN(Date.parse(out[0]!.pub_date))).toBe(false);
  });

  it('captures engagement signals', () => {
    const out = arcticShiftToItems({ data: [row({ score: 42, num_comments: 17 })] }, SPEC);
    expect(out[0]!.score).toBe(42);
    expect(out[0]!.num_comments).toBe(17);
  });

  it('skips stickied and NSFW posts', () => {
    const out = arcticShiftToItems({ data: [row({ stickied: true }), row({ over_18: true }), row()] }, SPEC);
    expect(out).toHaveLength(1);
  });

  it('strips html from selftext and /u/ from author', () => {
    const out = arcticShiftToItems({ data: [row({ selftext: '<p>Hi <b>there</b></p>', author: '/u/bot' })] }, SPEC);
    expect(out[0]!.text).toBe('Hi there');
    expect(out[0]!.author).toBe('bot');
  });

  it('skips empty/malformed/old/future rows and tolerates garbage', () => {
    const tooOld = Math.floor(Date.now() / 1000) - 30 * 86400;
    const future = Math.floor(Date.now() / 1000) + 30 * 86400;
    const out = arcticShiftToItems(
      {
        data: [
          row({ title: '' }),
          row({ permalink: '' }),
          row({ created_utc: 'nope' }),
          row({ created_utc: tooOld }),
          row({ created_utc: future }),
          row(),
        ],
      },
      SPEC
    );
    expect(out).toHaveLength(1);
    expect(arcticShiftToItems(null, SPEC)).toEqual([]);
    expect(arcticShiftToItems({ data: 'nope' }, SPEC)).toEqual([]);
    expect(arcticShiftToItems({ data: [null, 42] }, SPEC)).toEqual([]);
  });
});

describe('arcticShiftSearchUrl', () => {
  it('carries the load-bearing after window + limit + sort', () => {
    const url = arcticShiftSearchUrl({ name: 'cybersecurity' }, 25, 1_800_000_000);
    expect(url).toContain('subreddit=cybersecurity');
    expect(url).toContain('limit=25');
    expect(url).toContain('sort=desc');
    expect(url).toContain('after=1800000000');
  });
});

describe('LIVE_SUBS', () => {
  it('is a small bounded set for the cron subrequest budget', () => {
    expect(LIVE_SUBS.length).toBeGreaterThanOrEqual(6);
    expect(LIVE_SUBS.length).toBeLessThanOrEqual(10);
    expect(LIVE_SUBS.map((s) => s.name)).toContain('cybersecurity');
  });
});
