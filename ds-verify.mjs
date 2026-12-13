import { chromium } from 'playwright';
import { readFileSync, existsSync } from 'node:fs';

const DATA = 'public/data/digital-selection';
const index = JSON.parse(readFileSync(`${DATA}/index.json`, 'utf8'));
const slim = JSON.parse(readFileSync(`${DATA}/entries/index.json`, 'utf8')).entries;
const byId = new Map(slim.map((e) => [e.id, e]));
const bucketCache = new Map();
function bucketEntries(bucket) {
  if (!bucketCache.has(bucket)) {
    bucketCache.set(bucket, JSON.parse(readFileSync(`${DATA}/entries/buckets/${bucket}.json`, 'utf8')).entries);
  }
  return bucketCache.get(bucket);
}
function matches(r, opts) {
  const eq = (n, v) => !n || (v != null && String(v).toLowerCase() === n.trim().toLowerCase());
  if (opts.section && r.section.toLowerCase() !== opts.section.toLowerCase()) return false;
  if (!eq(opts.category, r.category)) return false;
  if (!eq(opts.subcategory, r.subcategory)) return false;
  if (opts.costGroup && r.costGroup.toLowerCase() !== opts.costGroup.toLowerCase()) return false;
  if (!eq(opts.country, r.country)) return false;
  if (!eq(opts.state, r.state)) return false;
  if (opts.platform && !r.platforms.some((p) => p.toLowerCase() === opts.platform.toLowerCase())) return false;
  if (opts.q) {
    const hay = `${r.name} ${r.category ?? ''} ${r.subcategory ?? ''} ${r.url} ${r.cost ?? ''}`.toLowerCase();
    if (!hay.includes(opts.q.trim().toLowerCase())) return false;
  }
  return true;
}

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
// The app registers a service worker that passthrough-fetches /api/*
// (fine in prod); Playwright cannot intercept SW-issued fetches, so
// neuter registration for this visual check only.
await page.addInitScript(() => {
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register = () => Promise.reject(new Error('disabled in test'));
  }
});
page.on('response', (r) => {
  if (r.status() >= 400) console.log('HTTP', r.status(), r.url().slice(0, 180));
});
page.on('requestfailed', (r) => console.log('REQFAIL', r.url().slice(0, 180), r.failure()?.errorText));

await page.route(/\/api\/v1\/digital-selection/, async (route) => {
  const url = new URL(route.request().url());
  const path = url.pathname.replace('/api/v1/digital-selection', '');
  const q = Object.fromEntries(url.searchParams.entries());
  const send = (body, status = 200) => {
    console.log('MOCK', status, path);
    return route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
  };
  try {
    if (path === '/' || path === '') return send(index);
    if (path === '/entries') {
      const limit = Math.min(Math.max(1, parseInt(q.limit || '100', 10) || 100), 500);
      const offset = Math.max(0, parseInt(q.offset || '0', 10) || 0);
      const filtered = slim.filter((r) => matches(r, q));
      return send({ count: Math.min(filtered.length, limit), total: filtered.length, entries: filtered.slice(offset, offset + limit) });
    }
    const entryMatch = path.match(/^\/entries\/([^/]+)$/);
    if (entryMatch) {
      const row = byId.get(decodeURIComponent(entryMatch[1]));
      if (!row) return send({ error: 'entry_not_found' }, 404);
      const body = bucketEntries(row.bucket).find((e) => e.id === row.id);
      return body ? send(body) : send({ error: 'entry_not_found' }, 404);
    }
    if (path === '/workflows') return send({ count: index.workflows.length, workflows: index.workflows });
    const wfMatch = path.match(/^\/workflows\/([^/]+)$/);
    if (wfMatch) {
      const f = `${DATA}/workflows/${decodeURIComponent(wfMatch[1])}.json`;
      if (!existsSync(f)) return send({ error: 'workflow_not_found' }, 404);
      return send(JSON.parse(readFileSync(f, 'utf8')));
    }
    if (path === '/facets') return send(index.facets);
    if (path === '/catalogs') return send({ count: index.catalogs.length, catalogs: index.catalogs });
    if (path === '/ethics') return send(index.ethics);
    if (path === '/about') return send(index.about);
    if (path === '/stats') return send({ source: index.source, license: index.license, counts: index.counts, generatedAt: index.generatedAt, cache: {} });
    return send({ error: 'not_found', path }, 404);
  } catch (err) {
    console.log('MOCK-ERR', path, String(err).slice(0, 300));
    return route.fulfill({ status: 500, contentType: 'application/json', body: JSON.stringify({ error: String(err) }) });
  }
});

const base = 'http://localhost:4173/threatintel/digital-selection';
await page.goto(base, { waitUntil: 'domcontentloaded', timeout: 60000 });
await page.waitForTimeout(4000);

const geo = page.getByText('GeoSpy', { exact: true }).first();
console.log('geospy-count', await geo.count());
if (await geo.count()) {
  await geo.click();
  await page.waitForTimeout(2500);
  await page.screenshot({ path: '/tmp/ds-local-detail.png' });
  const drawerText = await page.locator('[role="dialog"], aside, .drawer').first().innerText().catch(() => '(no drawer locator)');
  console.log('DRAWER:', String(drawerText).slice(0, 500).replace(/\n+/g, ' | '));
  await page.keyboard.press('Escape');
  await page.waitForTimeout(600);
}

await page.goto(`${base}#tasks`, { waitUntil: 'domcontentloaded' });
await page.waitForTimeout(4000);
await page.screenshot({ path: '/tmp/ds-local-tasks.png' });

await page.goto(`${base}#ethics`, { waitUntil: 'domcontentloaded' });
await page.waitForTimeout(2500);
await page.screenshot({ path: '/tmp/ds-local-ethics.png' });
console.log('ethics-head:', (await page.locator('body').innerText()).slice(0, 300).replace(/\n+/g, ' | '));

await browser.close();
console.log('DONE');
