import { describe, it, expect } from 'vitest';
import { ctiFyiPostToVictim, threatClusterVictimToVictim } from '../../src/routes/ransomware-recent';

describe('ctiFyiPostToVictim', () => {
  const base = {
    post_title: 'IDS Group',
    group_name: 'Rhysida',
    discovered: '2026-06-01 18:06:44.329263',
    post_url: 'http://rhysidafohrhyy2aszi7bm32tnjat5xri65fopcxkdfxhi4tidsg7cad.onion/#ids-group',
    screenshot_path: 'screenshots/rhysida/post_5ebc3d24b4830d60.webp',
  };

  it('maps a cti.fyi post to a normalized victim', () => {
    const v = ctiFyiPostToVictim(base)!;
    expect(v.victim).toBe('IDS Group');
    expect(v.group).toBe('rhysida'); // lowercased
    expect(v.origin).toBe('ctifyi');
    expect(v.discovered).toBe('2026-06-01T18:06:44.000Z'); // space+micros → ISO UTC
  });

  it('links the clearnet group page (not the raw .onion) and rehosts the screenshot', () => {
    const v = ctiFyiPostToVictim(base)!;
    expect(v.source_url).toBe('https://cti.fyi/groups/rhysida.html');
    expect(v.screen_url).toBe('https://cti.fyi/screenshots/rhysida/post_5ebc3d24b4830d60.webp');
    expect(v.source_url.startsWith('https://')).toBe(true);
  });

  it('omits screen_url when no screenshot is provided', () => {
    const v = ctiFyiPostToVictim({ ...base, screenshot_path: undefined })!;
    expect(v.screen_url).toBeUndefined();
  });

  it('returns null when victim, group, or date is missing', () => {
    expect(ctiFyiPostToVictim({ ...base, post_title: '' })).toBeNull();
    expect(ctiFyiPostToVictim({ ...base, group_name: undefined })).toBeNull();
    expect(ctiFyiPostToVictim({ ...base, discovered: undefined })).toBeNull();
  });

  it('returns null on an unparseable date', () => {
    expect(ctiFyiPostToVictim({ ...base, discovered: 'not-a-date' })).toBeNull();
  });
});

describe('threatClusterVictimToVictim (dark-web → ransomware live)', () => {
  const base = {
    victim: 'Garcia Law, LLC',
    group: 'rhysida',
    sector: 'Professional Services',
    country: 'US',
    pubDate: '2026-11-29T13:19:04.000Z',
    link: 'https://threatcluster.io/dark-web/victim/garcia-law-llc',
  };

  it('maps a mirrored dark-web victim to a ransomware.live row', () => {
    const v = threatClusterVictimToVictim(base, 0)!;
    expect(v.victim).toBe('Garcia Law, LLC');
    expect(v.group).toBe('rhysida');
    expect(v.origin).toBe('threatcluster');
    expect(v.discovered).toBe('2026-11-29T13:19:04.000Z');
    expect(v.country).toBe('US');
    expect(v.source_url).toBe(base.link);
  });

  it('falls back to the dark-web hub URL and drops rows without group/date', () => {
    const v = threatClusterVictimToVictim(
      { victim: 'Acme', group: 'Qilin', pubDate: base.pubDate, link: undefined },
      0
    )!;
    expect(v.source_url).toBe('https://threatcluster.io/dark-web');
    expect(v.country).toBeUndefined();
    expect(threatClusterVictimToVictim({ victim: 'Acme', group: undefined, pubDate: base.pubDate }, 0)).toBeNull();
    expect(threatClusterVictimToVictim({ ...base, pubDate: 'not-a-date' }, 0)).toBeNull();
  });

  it('excludes rows older than the rolling 7-day cutoff', () => {
    const now = Date.parse('2026-11-30T00:00:00.000Z');
    expect(threatClusterVictimToVictim(base, now - 7 * 24 * 3600 * 1000)).not.toBeNull();
    expect(
      threatClusterVictimToVictim({ ...base, pubDate: '2026-11-01T00:00:00.000Z' }, now - 7 * 24 * 3600 * 1000)
    ).toBeNull();
  });
});
