export type IndicatorType = 'ipv4' | 'ipv6' | 'domain' | 'url' | 'hash' | 'email' | 'unknown';

export type HashSubtype = 'md5' | 'sha1' | 'sha256';

/**
 * Detect the specific hash algorithm from a hex string.
 * Returns null if the input is not a recognized hash format.
 * This is intentionally separate from detectType() so the 'hash'
 * return value of that function is preserved for routing logic.
 */
export function detectHashSubtype(input: string): HashSubtype | null {
  const trimmed = input.trim().toLowerCase();
  if (/^[a-f0-9]{32}$/.test(trimmed)) return 'md5';
  if (/^[a-f0-9]{40}$/.test(trimmed)) return 'sha1';
  if (/^[a-f0-9]{64}$/.test(trimmed)) return 'sha256';
  return null;
}

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const IPV6_RE = /^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$/;
const HASH_RE = /^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$/;
const DOMAIN_RE = /^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/;
const URL_RE = /^https?:\/\/[^\s]+$/i;
const EMAIL_RE = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;

/**
 * Refang a defanged indicator into its canonical form. Threat reports
 * neuter IOCs so they can't be clicked/auto-linked; analysts paste those
 * straight in. We undo the most common neutering: `hxxp://`, bracket/
 * paren/brace-wrapped dots and ats (`[.]`, `(.)`, `{.}`, `(dot)`, `[at]`),
 * `[://]`, `[:]`, and the spelled-out ` dot ` separator. Conservative on
 * purpose (no bare ` at `, which collides with English) and idempotent on
 * already-clean input.
 */
export function refang(input: string): string {
  return input
    .replace(/hxxps?:\/\//gi, (m) => m.replace(/hxxp/i, 'http'))
    .replace(/\[:\/\/\]/g, '://')
    .replace(/[[({]\s*\.\s*[\])}]/g, '.') // [.] (.) {.}
    .replace(/[[({]\s*dot\s*[\])}]/gi, '.') // [dot] (dot) {dot}
    .replace(/([a-z0-9])\s+dot\s+([a-z0-9])/gi, '$1.$2') // evil dot com
    .replace(/\[:\]/g, ':')
    .replace(/[[({]\s*at\s*[\])}]/gi, '@'); // [at] (at) {at}
}

export function defang(input: string): string {
  return input.replace(/^https?:\/\//i, (m) => m.replace(/http/i, 'hxxp')).replace(/(?<!\[)\.(?!\])/g, '[.]');
}

export function detectType(rawInput: string): IndicatorType {
  const input = refang(rawInput.trim());
  if (!input) return 'unknown';
  if (URL_RE.test(input)) return 'url';
  if (EMAIL_RE.test(input)) return 'email';
  if (IPV4_RE.test(input)) {
    const parts = input.split('.').map(Number);
    if (parts.every((p) => p >= 0 && p <= 255)) return 'ipv4';
  }
  if (IPV6_RE.test(input) && input.includes(':')) return 'ipv6';
  if (HASH_RE.test(input)) return 'hash';
  if (DOMAIN_RE.test(input)) return 'domain';
  return 'unknown';
}
