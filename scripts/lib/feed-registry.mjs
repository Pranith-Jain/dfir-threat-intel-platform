/**
 * Single source of truth for the mirrored advisory/article feeds.
 *
 * A new feed starts here: add an entry with its public surface, output dir,
 * item cap and in-product destination. The sync scripts read their shared
 * constants from this file so caps, UA and provenance cannot drift between
 * mirrors, and the registry test pins the required fields.
 *
 * This registry is intentionally small — parsers stay per-source because the
 * upstream shapes differ (Atom, JSON catalog + RSS, JSON API).
 */
export const SYNC_UA = 'Mozilla/5.0 (compatible; pranithjain-sync/1.0; +https://pranithjain.qzz.io)';

export const FEEDS = Object.freeze({
  cantina: {
    label: 'Cantina Intel',
    site: 'https://intel.cantina.security',
    dataDir: 'cantina',
    tabPath: '/threatintel/cves/cantina',
    maxItems: 300,
    sourceKind: 'raw',
  },
  ticsg: {
    label: 'tic.sg Threat Intelligence Centre',
    site: 'https://tic.sg',
    dataDir: 'ticsg',
    tabPath: '/threatintel/cves/tic-sg',
    maxItems: 200,
    sourceKind: 'raw',
  },
  secureflow: {
    label: 'SecureFlow',
    site: 'https://secureflow.scope-sentry.top',
    dataDir: 'secureflow',
    tabPath: '/threatintel/cves/secureflow',
    maxItems: 300,
    sourceKind: 'raw',
  },
});

export function feedMeta(id) {
  const feed = FEEDS[id];
  if (!feed) throw new Error(`unknown mirrored feed: ${id}`);
  return feed;
}

/** Validate the registry shape — used by the offline test. Pure. */
export function validateFeedRegistry(registry = FEEDS) {
  const errors = [];
  const dirs = new Set();
  const paths = new Set();
  for (const [id, feed] of Object.entries(registry)) {
    if (!/^[a-z0-9-]+$/.test(id)) errors.push(`${id}: invalid id`);
    for (const key of ['label', 'site', 'dataDir', 'tabPath']) {
      if (typeof feed?.[key] !== 'string' || !feed[key]) errors.push(`${id}: missing ${key}`);
    }
    if (!Number.isInteger(feed?.maxItems) || feed.maxItems < 1 || feed.maxItems > 1000) {
      errors.push(`${id}: maxItems must be 1..1000`);
    }
    if (feed?.sourceKind !== 'raw' && feed?.sourceKind !== 'derived') errors.push(`${id}: invalid sourceKind`);
    if (dirs.has(feed?.dataDir)) errors.push(`${id}: duplicate dataDir ${feed.dataDir}`);
    if (paths.has(feed?.tabPath)) errors.push(`${id}: duplicate tabPath ${feed.tabPath}`);
    dirs.add(feed?.dataDir);
    paths.add(feed?.tabPath);
  }
  return errors;
}
