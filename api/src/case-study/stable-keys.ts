/**
 * Lowercase, hyphen-separated token. Only `[a-z0-9-]` survives — `\w` used
 * to keep underscores, which leaked from upstream identifiers into candidate
 * keys and therefore into post slugs. The public blog route, the OG rewriter,
 * the blog-image route and the KV key layout all accept `[a-z0-9-]` only, so
 * a draft with `_` in its slug could never be approved (`invalid slug`).
 */
export function slugify(s: string): string {
  return s
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9\s-]/g, ' ')
    .replace(/\s+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '');
}

/**
 * Canonical blog slug — the only shape the public routes accept.
 *
 * Used to repair legacy slugs at approval time: drafts generated before the
 * `slugify` fix are already stored in KV under slugs containing `_` (e.g.
 * `living-threat-polinrider_campaign__…`), so they must stay approvable even
 * though the public validator rejects that shape.
 */
export function canonicalSlug(slug: string): string {
  return slug
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 200)
    .replace(/-+$/, '');
}

/** Post slug = `${candidate.key}-${slugified title}`, always canonical. */
export function postSlug(candidateKey: string, title: string): string {
  return canonicalSlug(`${candidateKey}-${slugify(title).slice(0, 40)}`);
}

function nonEmpty(s: string, field: string): string {
  if (!s || !s.trim()) throw new Error(`${field} must not be empty`);
  return s;
}

export function cveKey(cveId: string): string {
  return nonEmpty(cveId, 'cveId').toLowerCase();
}

export function actorKey(name: string): string {
  return `actor-${slugify(nonEmpty(name, 'name'))}`;
}

export function malwareKey(family: string): string {
  return `malware-${slugify(nonEmpty(family, 'family'))}`;
}

/**
 * Generic stable key for the RSS/JSON-derived topics (breach, scam, aisec,
 * intel). `seed` is the breach name / article title / CVE id — slugified
 * and truncated so keys stay bounded and dedupe-stable across runs.
 */
export function topicKey(prefix: string, seed: string): string {
  return `${prefix}-${slugify(nonEmpty(seed, 'seed')).slice(0, 60)}`;
}

export function slotIdFor(slotAtIso: string): string {
  return `slot-${slotAtIso.toLowerCase().replace(/[:.]/g, '-')}`;
}
