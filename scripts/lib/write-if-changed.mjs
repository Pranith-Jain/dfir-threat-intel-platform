/** Write JSON only when its data actually changed (ignoring the generatedAt
 * stamp). Lets high-frequency sync workflows run every few minutes without
 * producing a PR (or LLM/data churn) on every quiet tick.
 *
 * Callers with other volatile stamps (`syncedAt`, `fetchedAt`, `builtAt`, …)
 * pass `{ ignoreKeys: [...] }`. Keys are ignored at any depth in the payload.
 * When only ignored keys differ the existing file is left untouched, so the
 * previous timestamp remains on disk instead of churning the blob.
 */
import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';

function comparableJson(payload, ignoreKeys) {
  // Preserve the historical behaviour: top-level `generatedAt` is never part
  // of the comparison. Other ignored keys are stripped recursively via the
  // JSON replacer so arrays and nested objects are handled too.
  const top =
    payload && typeof payload === 'object' && !Array.isArray(payload)
      ? (() => {
          const { generatedAt: _generatedAt, ...rest } = payload;
          return rest;
        })()
      : payload;
  return JSON.stringify(top, (key, value) => (key && ignoreKeys.has(key) ? undefined : value));
}

function writeGuarded(file, payload, opts, compact) {
  const ignoreKeys = new Set(opts?.ignoreKeys ?? []);
  const canonical = comparableJson(payload, ignoreKeys);
  if (existsSync(file)) {
    try {
      const prev = JSON.parse(readFileSync(file, 'utf8'));
      if (comparableJson(prev, ignoreKeys) === canonical) {
        console.log(`  = unchanged: ${file}`);
        return false;
      }
    } catch {
      /* corrupt/legacy file — rewrite */
    }
  }
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, `${JSON.stringify(payload, null, compact ? undefined : 2)}\n`);
  return true;
}

/** Same change guard, compact output — for large derived arrays (e.g. the
 *  50k-row CVE catalog) where pretty-printing costs MBs on every page load. */
export function writeCompactJsonIfChanged(file, payload, opts = {}) {
  return writeGuarded(file, payload, opts, true);
}

export function writeJsonIfChanged(file, payload, opts = {}) {
  return writeGuarded(file, payload, opts, false);
}
