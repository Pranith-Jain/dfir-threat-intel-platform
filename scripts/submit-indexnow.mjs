#!/usr/bin/env node
/**
 * Submit every public URL in public/sitemap.xml to IndexNow
 * (https://www.indexnow.org) — the shared endpoint used by Bing, Yandex,
 * Seznam, Naver, Microsoft, … to accept change notifications within minutes
 * instead of waiting for a full re-crawl.
 *
 * Ownership is proven with a public key file: `public/<key>.txt` containing
 * exactly `<key>`, served at `https://pranithjain.qzz.io/<key>.txt`. The key
 * is not a secret — it's fetched by crawlers to verify domain control. A key
 * can also be supplied out-of-band via `INDEXNOW_KEY`.
 *
 * Payload shape (https://www.indexnow.org/documentation):
 *   POST <endpoint>
 *   Content-Type: application/json; charset=utf-8
 *   {
 *     "host": "pranithjain.qzz.io",
 *     "key": "<key>",
 *     "keyLocation": "https://pranithjain.qzz.io/<key>.txt",
 *     "urlList": [ ... ]
 *   }
 *
 * Behaviour:
 *   - No key found            → prints a notice and exits 0 (no-op, not an error)
 *   - `INDEXNOW_SUBMIT=false` → skip
 *   - HTTP failure / timeout  → logs a warning, exits 0 (never blocks a deploy)
 *   - `SUBMIT_INDEXNOW_STRICT=1` → non-zero on submission failure
 *
 * Env:
 *   INDEXNOW_KEY        explicit key (defaults to scanning public/*.txt)
 *   INDEXNOW_ENDPOINT   default https://api.indexnow.org/indexnow
 *   SITE_ORIGIN         default https://pranithjain.qzz.io
 *   SITEMAP_PATH        default public/sitemap.xml
 */
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, '..');

const SITE_ORIGIN = (process.env.SITE_ORIGIN || 'https://pranithjain.qzz.io').replace(/\/+$/, '');
const ENDPOINT = process.env.INDEXNOW_ENDPOINT || 'https://api.indexnow.org/indexnow';
const MAX_URLS_PER_BATCH = 10_000;
// IndexNow key: 8–128 chars of a-z A-Z 0-9 - _  (spec: printable ASCII 0x21-0x7E range; hex keys are safest)
const KEY_RE = /^[a-zA-Z0-9-]{8,128}$/;

/** Pull `<loc>` URLs out of a sitemap XML string. */
export function extractSitemapUrls(xml) {
  const urls = [];
  const re = /<loc>\s*([^<\s][^<]*?)\s*<\/loc>/gi;
  let m;
  while ((m = re.exec(xml)) !== null) {
    const u = m[1].trim();
    if (u) urls.push(u);
  }
  return [...new Set(urls)];
}

/**
 * Find the IndexNow key. `INDEXNOW_KEY` wins; otherwise scan `publicDir` for
 * `<key>.txt` whose content trimmed equals `<key>`. Returns `''` when none.
 */
export function findIndexNowKey(publicDir, env = process.env) {
  const fromEnv = (env.INDEXNOW_KEY || '').trim();
  if (fromEnv && KEY_RE.test(fromEnv)) return fromEnv;
  let entries;
  try {
    entries = readdirSync(publicDir);
  } catch {
    return '';
  }
  for (const name of entries) {
    if (!name.endsWith('.txt')) continue;
    const stem = name.slice(0, -4);
    if (!KEY_RE.test(stem)) continue;
    let content;
    try {
      content = readFileSync(join(publicDir, name), 'utf8').trim();
    } catch {
      continue;
    }
    if (content === stem) return stem;
  }
  return '';
}

export function buildIndexNowPayload({ host, key, keyLocation, urlList }) {
  return { host, key, keyLocation, urlList };
}

/** Split `urls` into IndexNow batches of at most `size`. */
export function chunk(urls, size = MAX_URLS_PER_BATCH) {
  const out = [];
  for (let i = 0; i < urls.length; i += size) out.push(urls.slice(i, i + size));
  return out;
}

async function submitBatch(payload, timeoutMs = 15_000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(ENDPOINT, {
      method: 'POST',
      headers: { 'content-type': 'application/json; charset=utf-8' },
      body: JSON.stringify(payload),
      signal: ctrl.signal,
    });
    // IndexNow returns 200 (received) / 202 (accepted); 400 invalid; 403 key
    // invalid/not found; 429 too many; 422 URL host mismatch; 500 internal.
    const body = await res.text().catch(() => '');
    return { ok: res.status === 200 || res.status === 202, status: res.status, body: body.slice(0, 300) };
  } finally {
    clearTimeout(timer);
  }
}

async function main() {
  if (process.env.INDEXNOW_SUBMIT === 'false' || process.env.INDEXNOW_SUBMIT === '0') {
    console.log('IndexNow: INDEXNOW_SUBMIT=false — skipping.');
    return;
  }

  const publicDir = join(ROOT, 'public');
  const key = findIndexNowKey(publicDir);
  if (!key) {
    console.log(
      'IndexNow: no key found (public/<key>.txt containing <key>, or INDEXNOW_KEY) — skipping. ' +
        'Generate one: node -e "const k=require(\'crypto\').randomBytes(32).toString(\'hex\');require(\'fs\').writeFileSync(\'public/\'+k+\'.txt\',k)"'
    );
    return;
  }

  const sitemapPath = process.env.SITEMAP_PATH || join(ROOT, 'public', 'sitemap.xml');
  if (!existsSync(sitemapPath)) {
    console.warn(`IndexNow: sitemap not found at ${sitemapPath} — nothing to submit.`);
    return;
  }
  const urls = extractSitemapUrls(readFileSync(sitemapPath, 'utf8'));
  if (urls.length === 0) {
    console.warn('IndexNow: no <loc> URLs in sitemap — nothing to submit.');
    return;
  }

  // IndexNow requires `host` + `keyLocation` to match the host of every URL
  // in `urlList`. This site serves several hosts from one worker (apex +
  // tool subdomains crucible./panopticon./scout.…) — and the key file at
  // `<host>/<key>.txt` is served on each — so group URLs per host and submit
  // one (or more, batched) payload per host instead of filtering to one.
  const byHost = new Map();
  let invalid = 0;
  for (const u of urls) {
    try {
      const p = new URL(u);
      if (p.protocol !== 'http:' && p.protocol !== 'https:') { invalid += 1; continue; }
      if (!byHost.has(p.host)) byHost.set(p.host, []);
      byHost.get(p.host).push(u);
    } catch {
      invalid += 1;
    }
  }
  if (invalid > 0) console.warn(`IndexNow: skipping ${invalid} invalid/off-protocol URL(s).`);
  if (byHost.size === 0) return;

  const batches = []; // [{ host, keyLocation, urls }]
  for (const [host, hostUrls] of byHost) {
    const keyLocation = `https://${host}/${key}.txt`;
    for (const slice of chunk(hostUrls)) batches.push({ host, keyLocation, urls: slice });
  }

  const total = urls.length - invalid;
  console.log(`IndexNow: submitting ${total} URL(s) across ${byHost.size} host(s) in ${batches.length} batch(es) → ${ENDPOINT}`);
  for (const [host, hostUrls] of byHost) console.log(`  ${host}: ${hostUrls.length}`);
  let failed = 0;
  for (let i = 0; i < batches.length; i++) {
    const b = batches[i];
    const payload = buildIndexNowPayload({ host: b.host, key, keyLocation: b.keyLocation, urlList: b.urls });
    try {
      const r = await submitBatch(payload);
      console.log(`  batch ${i + 1}/${batches.length} [${b.host}]: HTTP ${r.status} ${r.ok ? 'OK' : `(${r.body})`}`);
      if (!r.ok) failed += 1;
    } catch (e) {
      failed += 1;
      console.warn(`  batch ${i + 1}/${batches.length} [${b.host}]: request failed — ${e instanceof Error ? e.message : e}`);
    }
  }
  if (failed > 0) {
    console.warn(`IndexNow: ${failed}/${batches.length} batch(es) not accepted; deploy not blocked.`);
    if (process.env.SUBMIT_INDEXNOW_STRICT === '1') process.exitCode = 1;
  } else {
    console.log('IndexNow: all batches accepted.');
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((e) => {
    console.warn('IndexNow: unexpected failure —', e instanceof Error ? e.message : e);
    if (process.env.SUBMIT_INDEXNOW_STRICT === '1') process.exitCode = 1;
  });
}
