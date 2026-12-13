/**
 * Unit tests for the Hacker News Algolia hit parser. Pure, no network.
 *   npx vitest run test/routes/hackernews-feed.test.ts
 */

import { describe, it, expect } from 'vitest';
import { algoliaHitsToItems } from '../../src/routes/hackernews-feed';

const NOW = Math.floor(Date.now() / 1000);

function hit(overrides: Record<string, unknown> = {}) {
  return {
    objectID: '12345',
    title: 'Ransomware gang claims hospital breach',
    url: 'https://example.com/story',
    author: 'researcher',
    points: 128,
    num_comments: 96,
    created_at_i: NOW - 3600,
    story_text: '',
    ...overrides,
  };
}

describe('algoliaHitsToItems', () => {
  it('maps a story hit into the feed shape with canonical HN link', () => {
    const out = algoliaHitsToItems({ hits: [hit()] }, 'ransomware', NOW);
    expect(out).toHaveLength(1);
    expect(out[0]!.id).toBe('12345');
    expect(out[0]!.hn_link).toBe('https://news.ycombinator.com/item?id=12345');
    expect(out[0]!.url).toBe('https://example.com/story');
    expect(out[0]!.author).toBe('researcher');
    expect(out[0]!.points).toBe(128);
    expect(out[0]!.num_comments).toBe(96);
    expect(out[0]!.query).toBe('ransomware');
    expect(Number.isNaN(Date.parse(out[0]!.pub_date))).toBe(false);
  });

  it('strips HTML from story_text and tolerates a missing url (Ask HN)', () => {
    const out = algoliaHitsToItems(
      { hits: [hit({ url: null, story_text: '<p>We were <b>breached</b> &amp; locked out.</p>' })] },
      'data breach',
      NOW
    );
    expect(out[0]!.url).toBeNull();
    expect(out[0]!.text).toBe('We were breached & locked out.');
  });

  it('skips missing ids/titles, invalid and out-of-window dates; tolerates garbage', () => {
    const tooOld = NOW - 30 * 86400;
    const future = NOW + 30 * 86400;
    const out = algoliaHitsToItems(
      {
        hits: [
          hit({ objectID: '' }),
          hit({ title: '' }),
          hit({ created_at_i: 'nope' }),
          hit({ created_at_i: tooOld }),
          hit({ created_at_i: future }),
          hit(),
        ],
      },
      'ransomware',
      NOW
    );
    expect(out).toHaveLength(1);
    expect(algoliaHitsToItems(null, 'x', NOW)).toEqual([]);
    expect(algoliaHitsToItems({ hits: 'nope' }, 'x', NOW)).toEqual([]);
    expect(algoliaHitsToItems({ hits: [null, 42] }, 'x', NOW)).toEqual([]);
  });
});
