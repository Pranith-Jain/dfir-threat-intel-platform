import { describe, it, expect } from 'vitest';
import {
  cveKey,
  actorKey,
  malwareKey,
  topicKey,
  slotIdFor,
  canonicalSlug,
  postSlug,
} from '../../src/case-study/stable-keys';

describe('stable-keys', () => {
  it('cveKey lowercases and normalizes', () => {
    expect(cveKey('CVE-2026-1234')).toBe('cve-2026-1234');
    expect(cveKey('cve-2026-1234')).toBe('cve-2026-1234');
  });

  it('actorKey slugifies group name', () => {
    expect(actorKey('FIN7')).toBe('actor-fin7');
    expect(actorKey('APT29 (Cozy Bear)')).toBe('actor-apt29-cozy-bear');
  });

  it('malwareKey slugifies family name', () => {
    expect(malwareKey('Lumma Stealer')).toBe('malware-lumma-stealer');
  });

  it('topicKey prefixes and bounds the seed', () => {
    expect(topicKey('infostealer', 'Warden Stealer v1.9')).toBe('infostealer-warden-stealer-v1-9');
    // Long seeds are truncated so KV keys stay bounded and dedupe-stable.
    const long = topicKey('darkweb', 'x'.repeat(200));
    expect(long.length).toBeLessThanOrEqual('darkweb-'.length + 60);
  });

  it('topicKey strips underscores leaked from upstream identifiers', () => {
    // Regression: `\w` in the old slugifier matched `_`, so living-threat
    // upstream slugs produced candidate keys (and post slugs) that the public
    // blog validator rejected.
    expect(topicKey('living-threat', 'PolinRider_Campaign__North_Korean_Threat')).toBe(
      'living-threat-polinrider-campaign-north-korean-threat'
    );
  });

  it('canonicalSlug repairs legacy slugs and keeps [a-z0-9-] only', () => {
    expect(canonicalSlug('living-threat-polinrider_campaign__north-korean-threat-')).toBe(
      'living-threat-polinrider-campaign-north-korean-threat'
    );
    expect(canonicalSlug('  Weird__Slug..With Spaces  ')).toBe('weird-slug-with-spaces');
    expect(canonicalSlug('a'.repeat(250))).toHaveLength(200);
  });

  it('postSlug is canonical for a candidate key and title containing underscores', () => {
    const slug = postSlug(
      'living-threat-exploitation_of_cve-2026-84869',
      'Exploitation of CVE-2026-84869: ScreenConnect'
    );
    expect(slug).toMatch(/^[a-z0-9-]+$/);
    expect(slug.startsWith('living-threat-exploitation-of-cve-2026-84869')).toBe(true);
    expect(slug.endsWith('-')).toBe(false);
  });

  it('slotIdFor is deterministic per slot', () => {
    expect(slotIdFor('2026-05-19T14:23:00Z')).toBe('slot-2026-05-19t14-23-00z');
  });

  it('rejects empty input', () => {
    expect(() => cveKey('')).toThrow();
    expect(() => actorKey('')).toThrow();
  });
});
