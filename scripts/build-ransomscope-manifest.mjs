#!/usr/bin/env node
/**
 * Mirror the redistributable slice of ransomscope.com into public/data/ransomscope/.
 *
 * LICENCE DISCIPLINE (see https://ransomscope.com/terms):
 *   - Ransomware.live-derived victim/group records are RESTRICTED: no raw-data
 *     publishing, no API/feed redistribution, no cloning of the dashboard.
 *   - CISA KEV, NVD, abuse.ch ThreatFox and MITRE ATT&CK records are OPEN.
 *   - RansomScope's public STIX 2.1 / TAXII 2.1 feed is explicitly TLP:CLEAR
 *     and freely redistributable, WITH restricted-source records withheld.
 *
 * Therefore this builder reads ONLY the public STIX bundle + RSS changelog.
 * It never calls the underlying Supabase REST tables (which carry restricted
 * rows) and never vendors upstream code, CSS, images or prose. Every record
 * keeps its upstream attribution and deep-links back to ransomscope.com.
 *
 * Output: public/data/ransomscope/{index.json,groups.json,victims.json,
 *         iocs.json,cves.json,detections.json,techniques.json,changelog.json}
 * Run:    node scripts/build-ransomscope-manifest.mjs
 *         node scripts/build-ransomscope-manifest.mjs --stix <bundle.json> --rss <feed.xml>
 */
import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { writeCompactJsonIfChanged, writeJsonIfChanged } from './lib/write-if-changed.mjs';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const OUT = join(ROOT, 'public', 'data', 'ransomscope');
const SITE = 'https://ransomscope.com';
const STIX_URL = `${SITE}/api/public/stix/bundle?collection=everything`;
const RSS_URL = `${SITE}/feed.xml`;
const UA = 'Mozilla/5.0 (compatible; pranithjain-sync/1.0; +https://pranithjain.qzz.io)';

const argValue = (flag) => {
  const i = process.argv.indexOf(flag);
  return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : null;
};
const clip = (s, n = 240) => (typeof s === 'string' ? s.trim().slice(0, n) : '');
const extUrl = (o, source) =>
  (o?.external_references ?? []).find((r) => r.source_name === source)?.url ?? null;

/** Decode XML entities without a DOM dependency (RSS feeds use the basic five). */
export function decodeXml(s) {
  return String(s ?? '')
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, '&')
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

const tag = (block, name) => {
  const m = block.match(new RegExp(`<${name}[^>]*>([\\s\\S]*?)</${name}>`, 'i'));
  return m ? decodeXml(m[1]) : '';
};

/** Pure RSS changelog parser — exported for scripts/build-ransomscope.test.mjs. */
export function parseRansomScopeChangelog(xml) {
  const items = [...String(xml ?? '').matchAll(/<item>([\s\S]*?)<\/item>/gi)].map((m) => {
    const b = m[1];
    const guid = tag(b, 'guid');
    return {
      id: guid || tag(b, 'link'),
      title: clip(tag(b, 'title'), 240),
      category: tag(b, 'category').toLowerCase(),
      published: tag(b, 'pubDate'),
      url: tag(b, 'link') || `${SITE}/changelog`,
      summary: clip(tag(b, 'description'), 600),
    };
  });
  return items.filter((x) => x.title);
}

/**
 * Pure STIX → flat manifest parser. Only TLP:CLEAR objects appear in the
 * upstream bundle; restricted Ransomware.live records are withheld there by
 * the producer, so nothing here needs a second restriction filter.
 */
export function parseRansomScopeStix(bundle) {
  const objs = Array.isArray(bundle?.objects) ? bundle.objects : [];
  const byId = new Map(objs.map((o) => [o.id, o]));
  const nameOf = (id) => byId.get(id)?.name ?? null;

  // Relationships: IOC → group (indicates), detection → group (detects),
  // group → technique (uses), intrusion-set → threat-actor (attributed-to).
  const rel = { indicates: new Map(), detects: new Map(), uses: new Map(), attributed: new Map() };
  for (const r of objs) {
    if (r.type !== 'relationship') continue;
    const kind = r.relationship_type;
    if (kind === 'indicates') rel.indicates.set(r.source_ref, r.target_ref);
    else if (kind === 'detects') rel.detects.set(r.source_ref, r.target_ref);
    else if (kind === 'uses') {
      const arr = rel.uses.get(r.source_ref) ?? [];
      arr.push(r.target_ref);
      rel.uses.set(r.source_ref, arr);
    } else if (kind === 'attributed-to') rel.attributed.set(r.source_ref, r.target_ref);
  }

  const groups = objs
    .filter((o) => o.type === 'threat-actor' || o.type === 'intrusion-set')
    .map((o) => {
      const url = extUrl(o, 'ransomscope') ?? `${SITE}/groups`;
      return {
        id: o.id,
        type: o.type,
        name: clip(o.name, 160),
        slug: url.split('/').pop() || String(o.name ?? '').toLowerCase().replace(/[^a-z0-9]+/g, '-'),
        aliases: Array.isArray(o.aliases) ? o.aliases.slice(0, 12).map((a) => clip(a, 120)) : [],
        description: clip(o.description, 400),
        confidence: typeof o.confidence === 'number' ? o.confidence : null,
        url,
      };
    })
    .sort((a, b) => a.name.localeCompare(b.name));

  // Invert "group uses technique" into "technique used by groups".
  const usedByTechnique = new Map();
  for (const [groupId, techniqueIds] of rel.uses) {
    const groupName = groupsByIdName(groupId);
    for (const techniqueId of techniqueIds) {
      const arr = usedByTechnique.get(techniqueId) ?? [];
      if (groupName) arr.push(groupName);
      usedByTechnique.set(techniqueId, arr);
    }
  }
  function groupsByIdName(id) {
    return objs.find((o) => o.id === id)?.name ?? null;
  }

  const groupsById = new Map(groups.map((g) => [g.id, g]));
  const groupLabel = (id) => {
    const g = groupsById.get(id);
    return g ? { groupId: g.id, groupName: g.name } : { groupId: null, groupName: null };
  };

  const victims = objs
    .filter((o) => o.type === 'identity' && o.name !== 'RansomScope')
    .map((o) => ({
      id: o.id,
      name: clip(o.name, 200),
      kind: o.identity_class ?? null,
      description: clip(o.description, 300),
      url: extUrl(o, 'ransomscope') ?? `${SITE}/victims`,
    }));

  const sightingByVictim = new Map();
  for (const s of objs) {
    if (s.type !== 'sighting') continue;
    const victim = (s.where_sighted_refs ?? [])[0];
    if (!victim) continue;
    sightingByVictim.set(victim, {
      group: groupLabel(s.sighting_of_ref),
      firstSeen: s.first_seen ?? null,
      lastSeen: s.last_seen ?? null,
      count: typeof s.count === 'number' ? s.count : 1,
    });
  }
  for (const v of victims) {
    const s = sightingByVictim.get(v.id);
    Object.assign(v, s ? { ...s.group, firstSeen: s.firstSeen, lastSeen: s.lastSeen, sightingCount: s.count } : {
      groupId: null, groupName: null, firstSeen: null, lastSeen: null, sightingCount: 0,
    });
  }

  const iocs = objs
    .filter((o) => o.type === 'indicator' && o.pattern_type === 'stix')
    .map((o) => {
      const labels = Array.isArray(o.labels) ? o.labels : [];
      const type = labels.find((l) => ['sha256', 'sha1', 'md5', 'ip', 'domain', 'url', 'email', 'filename'].includes(l)) ?? 'other';
      return {
        id: o.id,
        type,
        value: clip(String(o.name ?? '').replace(/^[a-z0-9-]+:\s*/i, ''), 400),
        pattern: clip(o.pattern, 500),
        firstSeen: o.valid_from ?? null,
        confidence: typeof o.confidence === 'number' ? o.confidence : null,
        created: o.created ?? null,
        ...groupLabel(rel.indicates.get(o.id)),
        url: extUrl(o, 'ransomscope') ?? `${SITE}/iocs`,
        sourceUrl: type === 'sha256' || type === 'md5' || type === 'sha1' || type === 'ip' || type === 'domain' || type === 'url'
          ? 'https://abuse.ch/' : null,
      };
    });

  const detections = objs
    .filter((o) => o.type === 'indicator' && o.pattern_type !== 'stix')
    .map((o) => {
      const labels = Array.isArray(o.labels) ? o.labels : [];
      return {
        id: o.id,
        name: clip(o.name, 240),
        ruleType: o.pattern_type === 'splunk-spl' ? 'spl' : o.pattern_type,
        labels: labels.slice(0, 6),
        logic: clip(o.pattern, 2400),
        confidence: typeof o.confidence === 'number' ? o.confidence : null,
        created: o.created ?? null,
        ...groupLabel(rel.detects.get(o.id)),
        url: extUrl(o, 'ransomscope') ?? `${SITE}/detections`,
      };
    });

  const cves = objs
    .filter((o) => o.type === 'vulnerability')
    .map((o) => {
      const nvd = extUrl(o, 'cve') ?? '';
      const labels = Array.isArray(o.labels) ? o.labels : [];
      return {
        id: o.id,
        cveId: String(o.name ?? '').toUpperCase(),
        description: clip(o.description, 700),
        vendor: labels[0] ?? null,
        product: labels[1] ?? null,
        url: nvd || `${SITE}/cves`,
        scopeUrl: `${SITE}/cves`,
        created: o.created ?? null,
        modified: o.modified ?? null,
      };
    })
    .sort((a, b) => b.cveId.localeCompare(a.cveId));

  const techniques = objs
    .filter((o) => o.type === 'attack-pattern')
    .map((o) => {
      const mitre = (o.external_references ?? []).find((r) => r.source_name === 'mitre-attack');
      return {
        id: o.id,
        techniqueId: mitre?.external_id ?? null,
        name: clip(o.name, 200),
        tactic: o.kill_chain_phases?.[0]?.phase_name ?? null,
        description: clip(o.description, 320),
        usedBy: (usedByTechnique.get(o.id) ?? []).slice(0, 20),
        url: mitre?.url ?? `${SITE}/detections`,
      };
    })
    .filter((t) => t.techniqueId)
    .sort((a, b) => a.techniqueId.localeCompare(b.techniqueId));

  const relationships = objs
    .filter((o) => o.type === 'relationship')
    .map((o) => ({ kind: o.relationship_type, source: o.source_ref, target: o.target_ref }));

  return {
    groups, victims, iocs, detections, cves, techniques, relationships,
    counts: {
      groups: groups.length,
      victims: victims.length,
      iocs: iocs.length,
      detections: detections.length,
      cves: cves.length,
      techniques: techniques.length,
      relationships: relationships.length,
      bundleObjects: objs.length,
    },
  };
}

async function fetchText(url) {
  const res = await fetch(url, { headers: { 'user-agent': UA, accept: '*/*' } });
  if (!res.ok) throw new Error(`${url} → HTTP ${res.status}`);
  return res.text();
}

async function main() {
  const stixFile = argValue('--stix');
  const rssFile = argValue('--rss');
  const stixText = stixFile ? readFileSync(stixFile, 'utf8') : await fetchText(STIX_URL);
  const rssText = rssFile ? readFileSync(rssFile, 'utf8') : await fetchText(RSS_URL);

  let bundle;
  try {
    bundle = JSON.parse(stixText);
  } catch (e) {
    throw new Error(`STIX bundle is not JSON: ${e.message}`);
  }
  const parsed = parseRansomScopeStix(bundle);
  const changelog = parseRansomScopeChangelog(rssText);

  const generatedAt = new Date().toISOString();
  const upstream = {
    site: SITE,
    stixBundle: STIX_URL,
    taxiiDiscovery: `${SITE}/api/public/taxii2/`,
    rss: RSS_URL,
    licence: 'TLP:CLEAR — public STIX/TAXII feed; restricted Ransomware.live records withheld by the producer',
    terms: `${SITE}/terms`,
    methodology: `${SITE}/methodology`,
    sourcePolicy: [
      { source: 'ransomware.live', status: 'Restricted', redistribution: 'none — excluded from this mirror by the producer' },
      { source: 'CISA KEV', status: 'Open', redistribution: 'permitted' },
      { source: 'NVD (NIST)', status: 'Open', redistribution: 'permitted' },
      { source: 'abuse.ch ThreatFox', status: 'Open', redistribution: 'permitted (CC0)' },
      { source: 'MITRE ATT&CK', status: 'Open', redistribution: 'permitted' },
    ],
  };
  const notes = [
    'Mirror reads only the public TLP:CLEAR STIX bundle and RSS changelog — never the underlying Supabase REST tables.',
    'Ransomware.live-derived records are restricted by the upstream terms and are withheld from the producer STIX feed.',
    'No upstream code, CSS, images, leak samples or prose bodies are vendored; every record deep-links its source.',
    'STIX identifiers are deterministic and attribution is preserved on every object.',
  ];

  const index = {
    generatedAt,
    upstream,
    counts: { ...parsed.counts, changelog: changelog.length },
    groups: parsed.groups,
    techniqueIndex: parsed.techniques.map(({ id, techniqueId, name, tactic, url }) => ({ id, techniqueId, name, tactic, url })),
    cveSample: parsed.cves.slice(0, 24),
    iocSample: parsed.iocs.slice(0, 24),
    detectionSample: parsed.detections.slice(0, 24),
    changelog: changelog.slice(0, 40),
    notes,
  };

  mkdirSync(OUT, { recursive: true });
  writeJsonIfChanged(join(OUT, 'index.json'), index);
  writeCompactJsonIfChanged(join(OUT, 'groups.json'), { generatedAt, ...parsed.counts, groups: parsed.groups });
  writeCompactJsonIfChanged(join(OUT, 'victims.json'), { generatedAt, count: parsed.victims.length, victims: parsed.victims });
  writeCompactJsonIfChanged(join(OUT, 'iocs.json'), { generatedAt, count: parsed.iocs.length, iocs: parsed.iocs });
  writeCompactJsonIfChanged(join(OUT, 'cves.json'), { generatedAt, count: parsed.cves.length, cves: parsed.cves });
  writeCompactJsonIfChanged(join(OUT, 'detections.json'), { generatedAt, count: parsed.detections.length, detections: parsed.detections });
  writeCompactJsonIfChanged(join(OUT, 'techniques.json'), { generatedAt, count: parsed.techniques.length, techniques: parsed.techniques });
  writeCompactJsonIfChanged(join(OUT, 'changelog.json'), { generatedAt, count: changelog.length, changelog });

  console.log(
    `[ransomscope] groups=${parsed.counts.groups} victims=${parsed.counts.victims} iocs=${parsed.counts.iocs} ` +
      `cves=${parsed.counts.cves} detections=${parsed.counts.detections} techniques=${parsed.counts.techniques} changelog=${changelog.length}`
  );
}

if (process.argv[1] && import.meta.url === `file://${process.argv[1]}`) {
  main().catch((e) => {
    console.error(`[ransomscope] build failed: ${e.message}`);
    process.exit(1);
  });
}
