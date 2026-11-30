/** Write JSON only when its data actually changed (ignoring the generatedAt
 * stamp). Lets high-frequency sync workflows run every few minutes without
 * producing a PR (or LLM/data churn) on every quiet tick. */
import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';

/** Same change guard, compact output — for large derived arrays (e.g. the
 *  50k-row CVE catalog) where pretty-printing costs MBs on every page load. */
export function writeCompactJsonIfChanged(file, payload) {
  const next = JSON.parse(JSON.stringify(payload));
  const stamp = next.generatedAt;
  delete next.generatedAt;
  const canonical = JSON.stringify(next);
  if (existsSync(file)) {
    try {
      const prevText = readFileSync(file, 'utf8');
      const prev = JSON.parse(prevText);
      delete prev.generatedAt;
      if (JSON.stringify(prev) === canonical) {
        // Same data — but a legacy pretty-printed file still needs one
        // rewrite. Compare the bytes we would actually emit.
        const expected = `${JSON.stringify(stamp === undefined ? next : { ...next, generatedAt: stamp })}\n`;
        if (prevText === expected) {
          console.log(`  = unchanged: ${file}`);
          return false;
        }
      }
    } catch {
      /* corrupt/legacy file — rewrite */
    }
  }
  next.generatedAt = stamp;
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, `${JSON.stringify(next)}\n`);
  return true;
}

export function writeJsonIfChanged(file, payload) {
  const next = JSON.parse(JSON.stringify(payload));
  const stamp = next.generatedAt;
  delete next.generatedAt;
  if (existsSync(file)) {
    try {
      const prev = JSON.parse(readFileSync(file, 'utf8'));
      delete prev.generatedAt;
      if (JSON.stringify(prev) === JSON.stringify(next)) {
        console.log(`  = unchanged: ${file}`);
        return false;
      }
    } catch {
      /* corrupt/legacy file — rewrite */
    }
  }
  next.generatedAt = stamp;
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, `${JSON.stringify(next, null, 2)}\n`);
  return true;
}
