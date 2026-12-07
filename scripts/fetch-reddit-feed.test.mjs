/**
 * Unit tests for the pure helpers in scripts/fetch-reddit-feed.mjs — OAuth
 * token shaping + authenticated `/new` listing → feed-item mapping. No
 * network; the main() trigger is guarded on direct invocation.
 */
import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import {
  isRedditOAuthConfigured,
  redditBasicAuth,
  parseOAuthTokenResponse,
  redditListingToItems,
} from './fetch-reddit-feed.mjs';

const SPEC = { name: 'netsec', label: 'r/netsec', blurb: 'Practical netsec', topic: 'research' };

function listing(children) {
  return { kind: 'Listing', data: { children } };
}

function post(overrides = {}) {
  return {
    kind: 't3',
    data: {
      title: 'CVE-2026-1234 analysis',
      permalink: '/r/netsec/comments/abc/cve_2026_1234_analysis/',
      created_utc: Math.floor(Date.now() / 1000) - 3600,
      author: 'researcher',
      selftext: 'Details inside.',
      selftext_html: '<p>Details inside.</p>',
      ...overrides,
    },
  };
}

test('isRedditOAuthConfigured requires both client id + secret', () => {
  assert.equal(isRedditOAuthConfigured({}), false);
  assert.equal(isRedditOAuthConfigured({ REDDIT_CLIENT_ID: 'x' }), false);
  assert.equal(isRedditOAuthConfigured({ REDDIT_CLIENT_SECRET: 'y' }), false);
  assert.equal(isRedditOAuthConfigured({ REDDIT_CLIENT_ID: 'x', REDDIT_CLIENT_SECRET: 'y' }), true);
});

test('redditBasicAuth emits Basic base64(client_id:client_secret)', () => {
  const header = redditBasicAuth('myid', 'mysecret');
  assert.equal(header, `Basic ${Buffer.from('myid:mysecret').toString('base64')}`);
});

test('parseOAuthTokenResponse extracts token + expiry with safe defaults', () => {
  assert.deepEqual(parseOAuthTokenResponse({ access_token: 't', expires_in: 3600 }), { token: 't', expiresInSec: 3600 });
  assert.deepEqual(parseOAuthTokenResponse({ access_token: 't' }), { token: 't', expiresInSec: 3600 });
  assert.deepEqual(parseOAuthTokenResponse({ access_token: 't', expires_in: -5 }), { token: 't', expiresInSec: 3600 });
  assert.deepEqual(parseOAuthTokenResponse({ access_token: 't', expires_in: 'x' }), { token: 't', expiresInSec: 3600 });
  assert.equal(parseOAuthTokenResponse({ expires_in: 3600 }), null);
  assert.equal(parseOAuthTokenResponse(null), null);
});

test('redditListingToItems maps an authenticated /new listing', () => {
  const out = redditListingToItems(listing([post()]), SPEC);
  assert.equal(out.length, 1);
  const item = out[0];
  assert.equal(item.sub, 'netsec');
  assert.equal(item.sub_label, 'r/netsec');
  assert.equal(item.title, 'CVE-2026-1234 analysis');
  assert.equal(item.link, 'https://www.reddit.com/r/netsec/comments/abc/cve_2026_1234_analysis/');
  assert.equal(item.author, 'researcher');
  assert.equal(item.sub_topic, 'research');
  assert.equal(item.text, 'Details inside.');
  assert.ok(!Number.isNaN(Date.parse(item.pub_date)));
});

test('redditListingToItems prefers rendered selftext_html when present', () => {
  const out = redditListingToItems(listing([post({ selftext_html: '<p>Rendered <b>HTML</b>.</p>', selftext: 'x' })]), SPEC);
  assert.equal(out[0].text, 'Rendered HTML.');
});

test('redditListingToItems skips missing titles, links, invalid + too-old created_utc', () => {
  const tooOld = Math.floor(Date.now() / 1000) - 30 * 86400;
  const out = redditListingToItems(
    listing([
      post({ title: '' }),
      post({ title: '   ' }),
      post({ permalink: '', url: '' }),
      post({ created_utc: 'nope' }),
      post({ created_utc: tooOld }),
      post(),
    ]),
    SPEC
  );
  assert.equal(out.length, 1);
});

test('redditListingToItems falls back to external url + strips /u/ author prefix; tolerates garbage', () => {
  const out = redditListingToItems(listing([post({ permalink: '', url: 'https://example.com/x', author: '/u/bot' })]), SPEC);
  assert.equal(out[0].link, 'https://example.com/x');
  assert.equal(out[0].author, 'bot');
  assert.deepEqual(redditListingToItems(null, SPEC), []);
  assert.deepEqual(redditListingToItems({ data: {} }, SPEC), []);
  assert.deepEqual(redditListingToItems(listing([{}]), SPEC), []);
});
