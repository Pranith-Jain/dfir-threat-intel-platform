/**
 * dfir-manifests MCP tool registrations.
 *
 * Moved verbatim out of `DfirMcpServer.init()` in worker/mcp-server.ts.
 * `h` is the McpAgent instance typed as McpToolHost, so the bodies below
 * are unchanged: `h.tools(...)`, `h.env.*` and `h.apiKey` resolve
 * against that host at call time.
 *
 * All tools here read static JSON manifests through the ASSETS binding,
 * so the whole group stays unregistered when ASSETS is unbound — matching
 * the `if (h.env.ASSETS)` block this was extracted from.
 */

import { untrustedToolResult } from './core';
import { z } from 'zod';

import type { McpToolHost } from './host';

// ── imports restored after the mcp-server split ──────────────
// The tool bodies below were moved out of DfirMcpServer.init()
// without carrying these dependencies, which left 221 dangling
// names. esbuild does not typecheck free variables, so the Worker
// still bundled and deployed while every tool that touched one threw
// ReferenceError at call time. Fixed alongside the tsc (worker) gate.
import {
  aiPlaybookStats,
  filterAiPlaybookRiskIds,
  getAiPlaybookCveRefs,
  getAiPlaybookLayer,
  getAiPlaybookRiskId,
  listAiPlaybookLayers,
  loadAiPlaybookIndex,
  riskIdsForLayer,
} from '../lib/ai-playbook-manifest';
import {
  anarchyCacheStats,
  filterAnarchyCourses,
  getAnarchyCourse,
  loadAnarchyIndex,
  recommendAnarchyCourses,
  similarAnarchyCourses,
} from '../lib/anarchy-manifest';
import {
  cairnCacheStats,
  filterCairnFilters,
  getCairnFamily,
  getCairnRule,
  listCairnFamilies,
  listCairnRules,
  loadCairnArchetypes,
  loadCairnFilters,
  loadCairnIndex,
  scanCairnText,
} from '../lib/cairn-manifest';
import {
  classifyConsent,
  denaliCacheStats,
  evaluateFailedSignins,
  evaluateRiskySequences,
  getDenaliDoc,
  getDenaliRule,
  listDenaliDocs,
  listDenaliRules,
  loadDenaliIndex,
  loadDenaliRules,
  loadDenaliTaxonomy,
} from '../lib/denali-manifest';
import {
  getNovaRule,
  listNovaRules,
  loadNovaIndex,
  loadNovaTaxonomy,
  novaCacheStats,
  scanNovaPrompt,
} from '../lib/nova-manifest';

// ORCA AI Incident Archive (CC BY 4.0) + MMD toolkit catalog
import {
  filterOrcaIncidents,
  getOrcaIncident,
  loadOrcaIndex,
  loadOrcaStats,
  loadOrcaCommits,
  orcaCacheStats,
} from '../lib/orca-manifest';
// HI / OH / KP — three public-source replication verticals (metadata + links only).
import { filterHiIncidents, getHiIncident, hiCacheStats, loadHiIndex, loadHiStats } from '../lib/hi-manifest';
import {
  filterOhHarnesses,
  getOhHarness,
  loadOhIndex,
  loadOhSideFile,
  ohCacheStats,
  type OhSource,
} from '../lib/oh-manifest';
import { filterKpExploits, filterKpTools, getKpFeed, kpCacheStats, loadKpIndex } from '../lib/kp-manifest';
import { getMmdCategory, listMmdTools, loadMmdCommits, loadMmdIndex, mmdCacheStats } from '../lib/mmd-manifest';
// RansomScope — TLP:CLEAR STIX/TAXII mirror; restricted-source records withheld upstream.
import {
  filterRscRows,
  getRscGroup,
  loadRansomScopeIndex,
  loadRscCves,
  loadRscDetections,
  loadRscGroups,
  loadRscIocs,
  ransomScopeCacheStats,
} from '../lib/ransomscope-manifest';
// BreachHouse — public-HTML metadata mirror (no API calls, no gated content).
import {
  filterBhRows,
  getBhCountry,
  loadBhBreaches,
  loadBhCountries,
  loadBhGroups,
  loadBhVictims,
  loadBreachHouseIndex,
  breachHouseCacheStats,
} from '../lib/breachhouse-manifest';
import { bttCacheStats, filterBttTools, loadBttIndex } from '../lib/blue-team-tools-manifest';
import { filterPrtfTechniques, getPrtfTechnique, loadPrtfIndex } from '../lib/prtf-manifest';
import { filterAiCtiRows, loadAiCtiIndex } from '../lib/ai-cti-feed-manifest';
import { filterThreatFeeds, loadThreatFeedIndex } from '../lib/threatfeed-manifest';
import {
  filterNamedLinks,
  filterReconSources,
  getReconSource,
  loadReconSourcesIndex,
  reconSourcesCacheStats,
} from '../lib/recon-sources-manifest';
// Vulnology — Lean 4 CWE formalisation metadata (PolyForm Noncommercial).
import {
  filterVulnologyWeaknesses,
  getVulnologyWeaknessFromIndex,
  loadVulnologyIndex,
  vulnologyCacheStats,
} from '../lib/vulnology-manifest';
// ARTEX Intel — MIT-licensed IOC lookup (intel-sauron-ai/artex_intel).
import {
  artexIntelCacheStats,
  filterArtexIntelIocs,
  loadArtexIntelIndex,
  loadArtexIntelIocs,
  lookupArtexIntelIndicator,
} from '../lib/artex-intel-manifest';
// 1200km / AdversaryGraph / Threat Matrix — metadata-only reference mirror.
import {
  adversaryGraphCacheStats,
  filterAdversaryGraphGuides,
  filterAdversaryGraphResearch,
  loadAdversaryGraphIndex,
} from '../lib/adversarygraph-manifest';
// Darkus — original TypeScript port of the onion search flow (GPL-3.0 upstream).
import {
  DARKUS_BLACKLIST,
  DARKUS_COMMANDS,
  DARKUS_ENGINES,
  darkusStats,
  isBanned,
  md5Hex,
  parseEngineResults,
  searchUrlFor,
} from '../lib/darkus';
// AAD — ThreatDefence agentic attack detections (MIT) + ART — Atomic Red Team.
import {
  aadCacheStats,
  filterAadFrameworks,
  filterAadIndicators,
  getAadFramework,
  loadAadAttack,
  loadAadIndex,
} from '../lib/aad-manifest';
import { artCacheStats, filterArtTechniques, getArtTechnique, loadArtIndex } from '../lib/art-manifest';
import { filterArtifacts, getWinRegArtifact, loadWinRegIndex, winRegCacheStats } from '../lib/winreg-manifest';
import type { DenaliActivity } from '../lib/denali-manifest';
export function registerDfirManifestsTools(h: McpToolHost): void {
  // Was: `if (h.env.ASSETS) { const ASSETS = h.env.ASSETS; ... }`
  const ASSETS = h.env.ASSETS;
  if (!ASSETS) return;

  // ── WinReg DFIR tools ──────────────────────────────────────────
  // Windows Registry forensic artifact reference. 292 artifacts, 16
  // categories, mapped to MITRE ATT&CK. Data ships in
  // public/data/winreg/ built from the upstream schema at
  // github.com/dfir-scripts/dfir-scripts.github.io (MIT).
  // Upstream: https://dfir-scripts.github.io/registry/

  h.tools(
    'winreg_list_artifacts',
    'List Windows Registry forensic artifacts from the WinReg DFIR reference. Filter by category, hive, MITRE technique, or free-text keyword.',
    {
      category: z.string().optional().describe('Restrict to a single category key (e.g. "autostart_and_persistence")'),
      hive: z
        .string()
        .optional()
        .describe('Filter by registry hive (NTUSER, SOFTWARE, SYSTEM, SAM, SECURITY, AMCACHE, USRCLASS)'),
      technique: z.string().optional().describe('Filter by MITRE ATT&CK technique ID (e.g. "T1547.001")'),
      keyword: z
        .string()
        .optional()
        .describe('Case-insensitive substring match against name, category, hive, technique, or tool'),
      limit: z.number().int().min(1).max(292).optional().describe('Max artifacts to return (default 50)'),
    },
    async ({ category, hive, technique, keyword, limit }) => {
      const idx = await loadWinRegIndex(ASSETS);
      const artifacts = filterArtifacts(idx, { category, hive, technique, keyword, limit: limit ?? 50 });
      return untrustedToolResult({
        total: idx.counts.artifacts,
        returned: artifacts.length,
        source: idx.source,
        sourceUrl: idx.sourceUrl,
        license: idx.license,
        replicatedAt: idx.replicatedAt,
        artifacts,
      });
    }
  );

  h.tools(
    'winreg_get_artifact',
    'Return the full body of a single Windows Registry forensic artifact by slug. Includes registry keys, description, forensic value, parsers, and MITRE mapping. Use winreg_list_artifacts first to discover slugs.',
    {
      slug: z
        .string()
        .describe(
          'Artifact slug, e.g. "autostart-and-persistence-run-runonce-autostart-keys". Get these from winreg_list_artifacts.'
        ),
    },
    async ({ slug }) => {
      const body = await getWinRegArtifact(ASSETS, slug);
      if (!body) {
        return untrustedToolResult({
          error: 'artifact_not_found',
          slug,
          hint: 'Call winreg_list_artifacts to see available slugs.',
        });
      }
      return untrustedToolResult(body);
    }
  );

  h.tools(
    'winreg_list_categories',
    'List the Windows Registry artifact categories in the WinReg DFIR reference. Returns category keys, names, descriptions, and artifact counts.',
    {},
    async () => {
      const idx = await loadWinRegIndex(ASSETS);
      return untrustedToolResult({
        total: idx.categories.length,
        source: idx.source,
        sourceUrl: idx.sourceUrl,
        categories: idx.categories,
      });
    }
  );

  h.tools(
    'anarchy_list_courses',
    'List courses from the Anarchy (kazamadono.github.io) portal — 1708 courses across 20 tracks (AI/ML, Low Level, PsyOps, Defensive, Offensive, OSINT, Game Hacking, BugBounty, Crypto, Reversing, Cloud, Forensics, CTF, Blockchain, IoT/HW, Dev/CS, Math). Filter by tag, difficulty, provider, hours, or free-text query. Daily sync from https://kazamadono.github.io/courses.json.',
    {
      tag: z
        .string()
        .optional()
        .describe(
          'Filter by tag: aiml, exploits, psyops, bio, infra, blue, red, osint, game, webappsec, crypto, re, mobile, cloud, forensics, ctf, blockchain, iot, dev, math, project'
        ),
      q: z.string().optional().describe('Free-text search across title, preview, tags, provider'),
      difficulty: z.enum(['beginner', 'intermediate', 'advanced']).optional().describe('Filter by difficulty'),
      provider: z
        .string()
        .optional()
        .describe('Filter by provider name/host substring (e.g. "TryHackMe", "github.com")'),
      maxHours: z.number().int().min(1).max(12).optional().describe('Only courses <= this many hours'),
      sort: z.enum(['id', 'hours', 'difficulty']).optional().describe('Sort results'),
      limit: z.number().int().min(1).max(500).optional().describe('Max courses to return (default 50)'),
    },
    async ({ tag, q, difficulty, provider, maxHours, sort, limit }) => {
      const idx = await loadAnarchyIndex(ASSETS);
      const filtered = filterAnarchyCourses(idx, {
        tag,
        q,
        difficulty,
        provider,
        maxHours,
        sort,
        limit: limit ?? 50,
      });
      return untrustedToolResult({
        total: idx.counts.courses,
        returned: filtered.length,
        categories: idx.categories,
        syncedAt: idx.syncedAt,
        builtAt: idx.builtAt,
        source: idx.source,
        sourceUrl: idx.url,
        courses: filtered,
      });
    }
  );

  h.tools(
    'anarchy_recommend',
    'Rank Anarchy courses for a user library. Deterministic scorer (no LLM): tag affinity with saved/done/doing courses, same-provider affinity, and a difficulty ladder one rung above completed courses. Excludes library courses. Empty library returns beginner-friendly popular picks.',
    {
      saved: z.array(z.string()).optional().describe('Bookmarked course IDs, e.g. ["0001","0042"]'),
      done: z.array(z.string()).optional().describe('Completed course IDs'),
      doing: z.array(z.string()).optional().describe('In-progress course IDs'),
      maxHours: z.number().int().min(1).max(12).optional().describe('Only courses within this many hours'),
      limit: z.number().int().min(1).max(50).optional().describe('Max recommendations (default 12)'),
    },
    async ({ saved, done, doing, maxHours, limit }) => {
      const idx = await loadAnarchyIndex(ASSETS);
      const recs = recommendAnarchyCourses(idx, { saved, done, doing, maxHours, limit: limit ?? 12 });
      return untrustedToolResult({
        total: idx.counts.courses,
        returned: recs.length,
        recommendations: recs.map((r) => ({ ...r.course, score: r.score, reasons: r.reasons })),
      });
    }
  );

  h.tools(
    'anarchy_similar',
    'Courses similar to one Anarchy course: shared tracks first, then same provider, then same difficulty. Use anarchy_list_courses first to discover IDs.',
    {
      id: z.string().describe('Course ID, e.g. "0001".'),
      limit: z.number().int().min(1).max(20).optional().describe('Max similar courses (default 4)'),
    },
    async ({ id, limit }) => {
      const idx = await loadAnarchyIndex(ASSETS);
      const sims = similarAnarchyCourses(idx, id, limit ?? 4);
      if (sims.length === 0)
        return untrustedToolResult({
          error: `anarchy course not found: ${id}`,
          hint: 'Call anarchy_list_courses to see available IDs.',
        });
      return untrustedToolResult({
        id,
        returned: sims.length,
        similar: sims.map((r) => ({ ...r.course, score: r.score, reasons: r.reasons })),
      });
    }
  );

  h.tools(
    'anarchy_get_course',
    'Return the full body of a single Anarchy course by ID. Includes title, full description, tags, and external href. Use anarchy_list_courses first to discover IDs.',
    {
      id: z.string().describe('Course ID, e.g. "0001" or "0420". Get these from anarchy_list_courses.'),
    },
    async ({ id }) => {
      const body = await getAnarchyCourse(ASSETS, String(id).padStart(4, '0'));
      if (!body)
        return untrustedToolResult({
          error: `anarchy course not found: ${id}`,
          hint: 'Call anarchy_list_courses to see available IDs.',
        });
      return untrustedToolResult(body);
    }
  );

  h.tools(
    'anarchy_stats',
    'Return cache + manifest stats for the Anarchy course catalog: course counts, top tags, sync timestamps, and LRU cache hit/miss ratios.',
    {},
    async () => {
      const idx = await loadAnarchyIndex(ASSETS);
      return untrustedToolResult({
        counts: idx.counts,
        categories: idx.categories,
        topTags: idx.topTags,
        source: idx.source,
        sourceUrl: idx.url,
        syncedAt: idx.syncedAt,
        builtAt: idx.builtAt,
        author: idx.author,
        authorUrl: idx.authorUrl,
        cache: anarchyCacheStats(),
      });
    }
  );

  h.tools(
    'winreg_stats',
    'Return cache + manifest stats for the WinReg DFIR data: artifact counts, hive types, MITRE technique coverage, and LRU body-cache hit/miss ratios.',
    {},
    async () => {
      const idx = await loadWinRegIndex(ASSETS);
      return untrustedToolResult({
        counts: idx.counts,
        hives: idx.hives,
        tactics: idx.tactics,
        techniques: idx.techniques,
        source: idx.source,
        sourceUrl: idx.sourceUrl,
        license: idx.license,
        replicatedAt: idx.replicatedAt,
        cache: winRegCacheStats(),
      });
    }
  );

  // ── CAIRN tools ─────────────────────────────────────────────────
  // Cisco-Talos Cognitive Artifact Intelligence Research Network (MIT):
  // 26 tiered YARA rules (T1 primitive / T2 behavioral / T3 family
  // attribution) over VT-metadata scan text, 27 acquisition filters,
  // A0–A11 archetypes, 10 family reports. Edge scan engine is a TS port
  // of cairn/rules.py (substring hits + condition subset, fail-closed).

  h.tools(
    'cairn_list_rules',
    'List CAIRN cognitive-artifact detection rules (26 total: 9 T1 primitive, 8 T2 behavioral, 9 T3 family attribution). Filter by tier, family, or keyword.',
    {
      tier: z.enum(['T1', 'T2', 'T3']).optional().describe('Filter by rule tier'),
      family: z.string().optional().describe('Filter by attributed family (e.g. "PromptLock")'),
      keyword: z.string().optional().describe('Substring match against name, class, or description'),
      limit: z.number().int().min(1).max(26).optional().describe('Max rules (default 50, capped at 26)'),
    },
    async ({ tier, family, keyword, limit }) => {
      const idx = await loadCairnIndex(ASSETS);
      const rules = listCairnRules(idx, { tier, family, keyword, limit: limit ?? 50 });
      return untrustedToolResult({ total: idx.counts.rules, returned: rules.length, source: idx.source, rules });
    }
  );

  h.tools(
    'cairn_get_rule',
    'Return the full body of a CAIRN rule: strings, condition, confidence, artifact class, family, and reference. Use cairn_list_rules first to discover names.',
    {
      name: z.string().describe('Rule name, e.g. "T3-PromptLock_LLM_Lua_Ransomware".'),
    },
    async ({ name }) => {
      const body = await getCairnRule(ASSETS, name);
      if (!body) {
        return untrustedToolResult({
          error: 'rule_not_found',
          name,
          hint: 'Call cairn_list_rules to see available names.',
        });
      }
      return untrustedToolResult(body);
    }
  );

  h.tools(
    'cairn_scan_text',
    'Run CAIRN tiered rules over pasted VT-metadata scan text (AV labels, PE strings, sandbox IOCs, ScriptBlock text). Returns T1/T2/T3 matches sorted with family attribution first. Pure local matching, no binary needed.',
    {
      text: z.string().min(1).max(200000).describe('Scan text to evaluate (up to 200KB)'),
      tier: z.enum(['T1', 'T2', 'T3']).optional().describe('Only evaluate rules at this tier'),
      rule: z.string().optional().describe('Only evaluate a single rule by name'),
      limit: z.number().int().min(1).max(26).optional().describe('Max matches to return'),
    },
    async ({ text, tier, rule, limit }) => {
      const idx = await loadCairnIndex(ASSETS);
      let names = idx.rules.map((r) => r.name);
      if (rule) names = names.filter((n) => n.toLowerCase() === rule.toLowerCase());
      if (tier) names = names.filter((n) => idx.rules.find((r) => r.name === n)?.tier === tier);
      if (names.length === 0) {
        return untrustedToolResult({
          error: 'no_rules_match_filter',
          hint: 'Call cairn_list_rules to see available names.',
        });
      }
      const full = (await Promise.all(names.map((n) => getCairnRule(ASSETS, n)))).filter((r) => r !== null);
      const matches = scanCairnText(full, text);
      const capped = typeof limit === 'number' ? matches.slice(0, limit) : matches;
      const tiers = [...new Set(capped.map((m) => m.tier))];
      return untrustedToolResult({
        matched: capped.length > 0,
        rulesEvaluated: full.length,
        topTier: tiers.includes('T3') ? 'T3' : tiers.includes('T2') ? 'T2' : tiers.includes('T1') ? 'T1' : null,
        families: [...new Set(capped.map((m) => m.family).filter(Boolean))],
        matches: capped,
      });
    }
  );

  h.tools(
    'cairn_list_families',
    'List the 10 published CAIRN AI-malware families (PROMPTLOCK, HONESTCUE, CLOSEDQUORUM, TEAMPCP, LAMEHUG, …) with platform and archetype. Filter by archetype (A0–A11) or keyword.',
    {
      archetype: z.string().optional().describe('Filter by archetype, e.g. "A1" or "A3"'),
      keyword: z.string().optional().describe('Substring match against name, platform, or summary'),
    },
    async ({ archetype, keyword }) => {
      const families = await listCairnFamilies(ASSETS, { archetype, keyword });
      return untrustedToolResult({ total: families.length, families });
    }
  );

  h.tools(
    'cairn_get_family',
    'Return the full CAIRN family report (summary + verbatim markdown body): samples, binary details, TTPs, detection guidance. Use cairn_list_families first to discover slugs.',
    {
      slug: z.string().describe('Family slug, e.g. "promptlock".'),
    },
    async ({ slug }) => {
      const body = await getCairnFamily(ASSETS, slug);
      if (!body) {
        return untrustedToolResult({
          error: 'family_not_found',
          slug,
          hint: 'Call cairn_list_families to see available slugs.',
        });
      }
      return untrustedToolResult(body);
    }
  );

  h.tools(
    'cairn_list_filters',
    'List the 27 CAIRN VirusTotal acquisition channels (24 enabled): discovery/prompt/agentic/runtime/api/evasion/offensive/script/hunt queries with min detections. Filter by category or keyword.',
    {
      category: z
        .string()
        .optional()
        .describe('Filter by category (discovery, prompt, agentic, runtime, api, evasion, offensive, script, hunt)'),
      enabled_only: z.boolean().optional().describe('Only enabled channels'),
      keyword: z.string().optional().describe('Substring match against name, description, or query text'),
    },
    async ({ category, enabled_only, keyword }) => {
      const data = await loadCairnFilters(ASSETS);
      const filters = filterCairnFilters(data, { category, enabledOnly: enabled_only, keyword });
      return untrustedToolResult({
        total: data.total,
        enabled: data.enabled,
        categories: data.categories,
        returned: filters.length,
        filters,
      });
    }
  );

  h.tools(
    'cairn_stats',
    'Return CAIRN manifest stats: rule counts by tier, filter/family/archetype counts, source + license, and edge cache ratios.',
    {},
    async () => {
      const idx = await loadCairnIndex(ASSETS);
      const arch = await loadCairnArchetypes(ASSETS);
      return untrustedToolResult({
        counts: idx.counts,
        filterCategories: idx.filterCategories,
        archetypes: arch.archetypes.map((a) => ({ id: a.id, name: a.name, families: a.families })),
        source: idx.source,
        sourceUrl: idx.sourceUrl,
        license: idx.license,
        replicatedAt: idx.replicatedAt,
        cache: cairnCacheStats(),
      });
    }
  );

  // ── NOVA tools ──────────────────────────────────────────────────
  // Prompt pattern matching (Nova-Hunting/nova-framework engine +
  // nova-rules collection, MIT): 69 .nov rules with
  // keywords/semantics/llm/condition sections. Edge evaluates keywords
  // only; semantics/llm stages are fail-closed gates.

  h.tools(
    'nova_list_rules',
    'List NOVA prompt-hunting rules (69 total across jailbreak, injection, encoding, exfiltration, incidents). Filter by category (e.g. "prompt_manipulation/jailbreak"), severity, or keyword.',
    {
      category: z.string().optional().describe('Filter by category slug'),
      severity: z.enum(['critical', 'high', 'medium', 'low', 'unknown']).optional().describe('Filter by severity'),
      keyword: z.string().optional().describe('Substring match against name, file, or description'),
      keyword_only: z.boolean().optional().describe('Only fully edge-evaluable rules (no semantics/llm gates)'),
      limit: z.number().int().min(1).max(69).optional().describe('Max rules (default 50)'),
    },
    async ({ category, severity, keyword, keyword_only, limit }) => {
      const idx = await loadNovaIndex(ASSETS);
      const rules = listNovaRules(idx, {
        category,
        severity,
        keyword,
        keywordOnly: keyword_only,
        limit: limit ?? 50,
      });
      return untrustedToolResult({ total: idx.counts.rules, returned: rules.length, source: idx.source, rules });
    }
  );

  h.tools(
    'nova_get_rule',
    'Return the full body of a NOVA rule: keyword/regex patterns, semantic prompts + thresholds, LLM prompts + thresholds, and the condition. Use nova_list_rules first to discover names.',
    {
      name: z.string().describe('Rule name, e.g. "PromptInjectionJailbreak".'),
    },
    async ({ name }) => {
      const body = await getNovaRule(ASSETS, name);
      if (!body) {
        return untrustedToolResult({
          error: 'rule_not_found',
          name,
          hint: 'Call nova_list_rules to see available names.',
        });
      }
      return untrustedToolResult(body);
    }
  );

  h.tools(
    'nova_scan_prompt',
    'Scan a prompt against NOVA rules on the edge (keyword/regex stage with Unicode normalization). Rules gated on semantics/LLM evaluation return needs-semantics/needs-llm instead of a false negative. Never sends the prompt anywhere.',
    {
      prompt: z.string().min(1).max(50000).describe('Prompt text to scan (up to 50KB)'),
      rule: z.string().optional().describe('Scan a single rule by name'),
      category: z.string().optional().describe('Only scan rules in this category'),
      severity: z.string().optional().describe('Only scan rules at this severity'),
      keyword_only: z.boolean().optional().describe('Only scan fully edge-evaluable rules'),
      limit: z.number().int().min(1).max(69).optional().describe('Max rules to evaluate'),
    },
    async ({ prompt, rule, category, severity, keyword_only, limit }) => {
      const idx = await loadNovaIndex(ASSETS);
      let slim = idx.rules;
      if (rule) slim = slim.filter((r) => r.name.toLowerCase() === rule.toLowerCase());
      if (category) slim = slim.filter((r) => (r.category ?? '').toLowerCase() === category.toLowerCase());
      if (severity) slim = slim.filter((r) => (r.severity ?? '').toLowerCase() === severity.toLowerCase());
      if (keyword_only) slim = slim.filter((r) => r.keywordOnly);
      if (typeof limit === 'number') slim = slim.slice(0, limit);
      if (slim.length === 0) {
        return untrustedToolResult({
          error: 'no_rules_match_filter',
          hint: 'Call nova_list_rules to see available names.',
        });
      }
      const full = (await Promise.all(slim.map((r) => getNovaRule(ASSETS, r.name)))).filter((r) => r !== null);
      const results = full.map((r) => scanNovaPrompt(r, prompt));
      const matched = results.filter((r) => r.matched);
      const gated = results.filter((r) => r.verdict === 'needs-semantics' || r.verdict === 'needs-llm');
      return untrustedToolResult({
        matched: matched.length > 0,
        rulesEvaluated: full.length,
        matches: matched.map((m) => ({
          rule: m.ruleName,
          matchingKeywords: m.matchingKeywords,
          condition: m.condition,
        })),
        gated: gated.map((g) => ({ rule: g.ruleName, verdict: g.verdict, warnings: g.evaluationWarnings })),
      });
    }
  );

  h.tools(
    'nova_taxonomy',
    'Return the NOVA threat taxonomy: 4 categories (prompt manipulation, abusing legitimate functions, suspicious prompt patterns, abnormal outputs) with 38 threat types and examples.',
    {},
    async () => {
      const tax = await loadNovaTaxonomy(ASSETS);
      return untrustedToolResult(tax);
    }
  );

  h.tools(
    'nova_stats',
    'Return NOVA manifest stats: rule/pattern counts, severity mix, keyword-only coverage, source + license, and edge cache ratios.',
    {},
    async () => {
      const idx = await loadNovaIndex(ASSETS);
      return untrustedToolResult({
        counts: idx.counts,
        byCategory: idx.byCategory,
        bySeverity: idx.bySeverity,
        source: idx.source,
        sourceUrl: idx.sourceUrl,
        engineSource: idx.engineSource,
        license: idx.license,
        replicatedAt: idx.replicatedAt,
        edgeNote: idx.edgeNote,
        cache: novaCacheStats(),
      });
    }
  );

  // ── ORCA tools ──────────────────────────────────────────────────
  // Open database of real-world AI agent security incidents
  // (Continuum-AI-Corp/Orca-AI-Incident-Archive, CC BY 4.0). 417 records,
  // 2024-12 → 2026-11, every record with ≥1 clickable primary source.

  h.tools(
    'orca_list_incidents',
    'List AI agent security incidents from the ORCA AI Incident Archive (417 records, 2024-12 → 2026-11). Filter by kind (incident/vulnerability/research/report/policy), severity, attack type (e.g. SUPPLY/WEAPON/MCP/IPI), real_harm, region, month, landmark, or keyword. kind=policy/report rows are informational moves, not incidents.',
    {
      kind: z
        .enum(['incident', 'vulnerability', 'research', 'report', 'policy'])
        .optional()
        .describe('Filter by record kind'),
      severity: z.enum(['critical', 'high', 'medium', 'low', 'info']).optional().describe('Filter by severity'),
      type: z.string().optional().describe('Attack type code, e.g. SUPPLY, WEAPON, MCP, IPI, CRED'),
      harm: z
        .enum(['true', 'false', 'null'])
        .optional()
        .describe("real_harm: 'true' = confirmed victim, 'false' = research demo, 'null' = policy/report"),
      region: z.string().optional().describe('e.g. GLOBAL, US, EU, CN'),
      month: z
        .string()
        .regex(/^\d{4}-\d{2}$/)
        .optional()
        .describe('Month, e.g. 2026-07'),
      landmark: z.boolean().optional().describe('Only landmark entries'),
      keyword: z.string().optional().describe('Substring match against title, types, regions'),
      limit: z.number().int().min(1).max(200).optional().describe('Max rows (default 30, capped at 200)'),
    },
    async ({ kind, severity, type, harm, region, month, landmark, keyword, limit }) => {
      const idx = await loadOrcaIndex(ASSETS);
      const realHarm = harm === undefined ? undefined : harm === 'null' ? null : harm === 'true' ? true : false;
      const rows = filterOrcaIncidents(idx.incidents, {
        kind,
        severity,
        type,
        realHarm,
        region,
        month,
        landmark,
        keyword,
        limit: limit ?? 30,
      });
      return untrustedToolResult({
        total: idx.counts.records,
        returned: rows.length,
        upstreamVersion: idx.upstreamVersion,
        source: idx.source,
        license: idx.license,
        incidents: rows,
      });
    }
  );

  h.tools(
    'orca_get_incident',
    'Return the full ORCA incident record: summary, confirmed sources with URLs, dates, severity, real_harm, ai_involvement, and a deep link to the upstream Markdown record. Use orca_list_incidents first to discover ids.',
    {
      id: z.string().describe('Record id, e.g. "2026-07-09-openai-agents-breach-huggingface".'),
    },
    async ({ id }) => {
      const body = await getOrcaIncident(ASSETS, id);
      if (!body) {
        return untrustedToolResult({
          error: 'incident_not_found',
          id,
          hint: 'Call orca_list_incidents to see available ids.',
        });
      }
      return untrustedToolResult(body);
    }
  );

  h.tools(
    'orca_stats',
    'Return ORCA archive stats: counts by severity/kind/type/region/real_harm, monthly volume, source totals, source + license, and cache state.',
    {},
    async () => {
      const idx = await loadOrcaIndex(ASSETS);
      const stats = await loadOrcaStats(ASSETS);
      return untrustedToolResult({
        upstreamVersion: idx.upstreamVersion,
        source: idx.source,
        sourceUrl: idx.sourceUrl,
        license: idx.license,
        stats: stats ?? idx.stats,
        cache: orcaCacheStats(),
      });
    }
  );

  h.tools(
    'orca_recent_activity',
    'Return recent upstream ORCA commits (record sweeps, corrections), last commit date, and the upstream web page URLs. The manifest rebuilds weekly, so new pushes surface here.',
    {},
    async () => {
      const idx = await loadOrcaIndex(ASSETS);
      const commits = await loadOrcaCommits(ASSETS);
      return untrustedToolResult({
        lastCommit: idx.lastCommit,
        source: idx.source,
        webPages: idx.webPages,
        commits: commits?.commits ?? idx.recentCommits ?? [],
      });
    }
  );

  // ── HI / OH / KP tools ──────────────────────────────────────────
  // Three replications of public sites: hackingincidents.ai (graded
  // AI-assisted attacks), offsecharnesses.ai (offensive-AI harnesses) and
  // kitploit.com/en (tools/CVEs/feeds — /api/ disallowed by robots.txt).
  // All data is untrusted external metadata; results are marked as such.

  h.tools(
    'hi_list_incidents',
    'List AI-assisted cyberattacks from hackingincidents.ai (286 graded reports, Jan 2023 → Nov 2026). Filter by evidence grade (confirmed/strong/suspected), autonomy, AI role, year, or keyword. Counts are published reports, not all attacks.',
    {
      confidence: z.enum(['confirmed', 'strong', 'suspected']).optional().describe('Evidence grade'),
      autonomy: z.enum(['assist', 'semi-autonomous', 'autonomous']).optional().describe('How much the AI ran'),
      role: z.string().optional().describe('AI role, e.g. recon, deepfake, malware-dev'),
      year: z.string().optional().describe('Year, e.g. 2026'),
      keyword: z.string().optional().describe('Substring match on title, actor, target, roles'),
      limit: z.number().int().min(1).max(200).optional().describe('Max rows (default 30)'),
    },
    async ({ confidence, autonomy, role, year, keyword, limit }) => {
      const idx = await loadHiIndex(ASSETS);
      const rows = filterHiIncidents(idx.incidents, { confidence, autonomy, role, year, keyword, limit: limit ?? 30 });
      return untrustedToolResult({
        total: idx.counts.records,
        returned: rows.length,
        source: idx.source,
        license: idx.license,
        incidents: rows,
      });
    }
  );

  h.tools(
    'hi_get_incident',
    'Return a full hackingincidents.ai record: summary, grade rationale, outcome, enrichment (models/harness/countries/sectors) and its primary sources with URLs. Use hi_list_incidents first to find ids.',
    { id: z.string().describe('Incident id, e.g. "artex-github-oauth-secrets-2026"') },
    async ({ id }) => {
      const body = await getHiIncident(ASSETS, id);
      if (!body)
        return untrustedToolResult({ error: 'incident_not_found', id, hint: 'Call hi_list_incidents for ids.' });
      return untrustedToolResult(body);
    }
  );

  h.tools(
    'hi_stats',
    'Return hackingincidents.ai ledger stats: counts by grade, year, autonomy, role, sector and country, source totals and cache state.',
    {},
    async () => {
      const idx = await loadHiIndex(ASSETS);
      const stats = await loadHiStats(ASSETS);
      return untrustedToolResult({
        source: idx.source,
        sourceUrl: idx.sourceUrl,
        license: idx.license,
        upstreamUpdated: idx.upstreamUpdated,
        counts: idx.counts,
        stats: stats ?? idx.stats,
        cache: hiCacheStats(),
      });
    }
  );

  h.tools(
    'oh_list_harnesses',
    'List open-source offensive-AI agent harnesses from offsecharnesses.ai (154 tracked, 14 in real attacks). Filter by table (evidence/field), tier (confirmed/observed/no attack on record), use tag, named actor or keyword. Outlined use tags are README claims, not tested results.',
    {
      table: z.enum(['evidence', 'field']).optional().describe('Evidence rows or field-only rows'),
      tier: z.enum(['confirmed', 'observed', 'no attack on record']).optional().describe('Evidence tier'),
      useTag: z.string().optional().describe('recon, scan, vuln, exploit, exploitdev, postex, research'),
      actor: z.string().optional().describe('Named attacker group or operator'),
      keyword: z.string().optional().describe('Substring match on name, description, actors'),
      limit: z.number().int().min(1).max(200).optional().describe('Max rows (default 30)'),
    },
    async ({ table, tier, useTag, actor, keyword, limit }) => {
      const idx = await loadOhIndex(ASSETS);
      const rows = filterOhHarnesses(idx.harnesses, { table, tier, useTag, actor, keyword, limit: limit ?? 30 });
      return untrustedToolResult({
        total: idx.counts.tracked,
        returned: rows.length,
        source: idx.source,
        license: idx.license,
        harnesses: rows,
      });
    }
  );

  h.tools(
    'oh_get_harness',
    'Return a full offsecharnesses.ai harness record: tier, actors, what it did, key figure, every use tag with its source quote, linked incidents and deep links. Use oh_list_harnesses first to find slugs.',
    { slug: z.string().describe('Harness slug, e.g. "artex", "cairn", "pentestgpt"') },
    async ({ slug }) => {
      const body = await getOhHarness(ASSETS, slug);
      if (!body)
        return untrustedToolResult({ error: 'harness_not_found', slug, hint: 'Call oh_list_harnesses for slugs.' });
      return untrustedToolResult(body);
    }
  );

  h.tools(
    'oh_sources',
    'Return the primary reports behind the Offsec Harness Index: publishers, dates, titles and URLs for every source in the index.',
    {},
    async () => {
      const idx = await loadOhIndex(ASSETS);
      const body = await loadOhSideFile<{ sources: OhSource[] }>(ASSETS, 'sources');
      return untrustedToolResult({
        source: idx.source,
        count: body?.sources.length ?? 0,
        sources: body?.sources ?? [],
        cache: ohCacheStats(),
      });
    }
  );

  h.tools(
    'kp_list_tools',
    'List newest security tools from kitploit.com/en (crawled HTML only — upstream robots.txt disallows /api/). Filter by category, provider (GitHub/GitLab) or keyword.',
    {
      category: z.string().optional().describe('Category label, e.g. "osint"'),
      provider: z.string().optional().describe('GitHub or GitLab'),
      keyword: z.string().optional().describe('Substring match on title, description, repo path'),
      limit: z.number().int().min(1).max(100).optional().describe('Max rows (default 30)'),
    },
    async ({ category, provider, keyword, limit }) => {
      const idx = await loadKpIndex(ASSETS);
      const rows = filterKpTools(idx.tools, { category, provider, keyword, limit: limit ?? 30 });
      return untrustedToolResult({
        total: idx.counts.tools,
        returned: rows.length,
        source: idx.source,
        license: idx.license,
        robots: idx.robots,
        tools: rows,
      });
    }
  );

  h.tools(
    'kp_list_exploits',
    'List newest CVE exploit evidence cards mirrored from kitploit.com/en with CVSS, EPSS and exploit counts. These are metadata cards only — no exploit code is stored. Filter by severity or keyword.',
    {
      severity: z.string().optional().describe('CVSS severity, e.g. critical, high'),
      keyword: z.string().optional().describe('CVE id or title substring'),
      limit: z.number().int().min(1).max(100).optional().describe('Max rows (default 30)'),
    },
    async ({ severity, keyword, limit }) => {
      const idx = await loadKpIndex(ASSETS);
      const rows = filterKpExploits(idx.exploits, { severity, keyword, limit: limit ?? 30 });
      return untrustedToolResult({
        total: idx.counts.exploits,
        returned: rows.length,
        source: idx.source,
        exploits: rows,
      });
    }
  );

  h.tools(
    'kp_get_feed',
    'Return a full Kitploit RSS feed mirrored locally: updates (50 items), exploits (100 items) or blog (recent posts). Each item carries title, URL, description, publication date and image URL.',
    {
      feed: z.enum(['updates', 'exploits', 'blog']).describe('Feed name'),
    },
    async ({ feed }) => {
      const items = await getKpFeed(ASSETS, feed);
      if (!items) return untrustedToolResult({ error: 'feed_not_found', feed, hint: 'Use updates, exploits or blog.' });
      return untrustedToolResult({ source: 'kitploit.com', feed, count: items.length, items });
    }
  );

  h.tools(
    'kp_stats',
    'Return Kitploit mirror stats: listed tools/exploits, feed item counts, provider/category/severity breakdowns, robots policy and cache state.',
    {},
    async () => {
      const idx = await loadKpIndex(ASSETS);
      return untrustedToolResult({
        source: idx.source,
        sourceUrl: idx.sourceUrl,
        license: idx.license,
        robots: idx.robots,
        counts: idx.counts,
        stats: idx.stats,
        cache: kpCacheStats(),
      });
    }
  );

  // ── MMD tools ───────────────────────────────────────────────────
  // ThreatFeed — MIT-licensed public feed catalog.
  h.tools(
    'tf_list_feeds',
    'List security RSS feeds from jozeta/ThreatFeed (181 feeds, 15 categories, MIT). Filter by category, keyword or enabled state. Every record links to the upstream feed.',
    {
      category: z.string().optional().describe('Category name, e.g. "Vulnerabilities"'),
      q: z.string().optional().describe('Keyword across name, id and tags'),
      enabled: z.boolean().optional().describe('Filter enabled/retired feeds'),
      limit: z.number().int().min(1).max(200).optional().describe('Max feeds (default 100)'),
    },
    async ({ category, q, enabled, limit }) => {
      const idx = await loadThreatFeedIndex(ASSETS);
      const feeds = filterThreatFeeds(idx, { category, q, enabled, limit: limit ?? 100 });
      return untrustedToolResult({ total: idx.counts.feeds, returned: feeds.length, feeds });
    }
  );

  h.tools('tf_stats', 'Counts for the ThreatFeed catalog: feeds, categories, enabled and retired.', {}, async () => {
    const idx = await loadThreatFeedIndex(ASSETS);
    return untrustedToolResult({ counts: idx.counts, categories: idx.categories, license: idx.license });
  });

  // ── Recon sources (rs_*) — 12 external recon/OSINT/AI-security surfaces.
  // CC0 asset-discovery mirror + AI-honeypot feed; keyless APIs (offensive.agency,
  // scanmalware) are proxied over REST, not MCP. Rest is metadata + deep links.
  h.tools(
    'rs_list_sources',
    'List the 12 integrated external recon sources (Awesome Asset Discovery CC0, ArtexPot, AI Honeypot feed, offensive.agency API, Offensive AI Intel, ARTEX.sh, ScanMalware, MaxIntel, OSINT.link, vulnlookup.ndaal.eu, aitmpl, HackLLM). Filter by kind (repo/site/api/feed/directory), access (mirror/live/feed/deep-link) or keyword, with each source licence.',
    {
      kind: z.string().optional().describe('repo | site | api | feed | directory'),
      access: z.string().optional().describe('mirror | live | feed | deep-link'),
      q: z.string().optional().describe('Keyword across name, summary and tags'),
      limit: z.number().int().min(1).max(100).optional().describe('Max sources (default 50)'),
    },
    async ({ kind, access, q, limit }) => {
      const idx = await loadReconSourcesIndex(ASSETS);
      const sources = filterReconSources(idx, { kind, access, q, limit: limit ?? 50 });
      return untrustedToolResult({ total: idx.counts.sources, returned: sources.length, sources });
    }
  );

  h.tools(
    'rs_get_source',
    'One recon source by id, with its mirrored section where one exists (asset-discovery entries, honeypot detections, API endpoint catalogs, dashboard slugs, article metadata).',
    { id: z.string().describe('Source id, e.g. offensive-agency, ai-honeypot, artexpot') },
    async ({ id }) => {
      const idx = await loadReconSourcesIndex(ASSETS);
      const source = getReconSource(idx, id);
      if (!source) return untrustedToolResult({ error: 'source_not_found', id });
      const section =
        source.id === 'awesome-asset-discovery'
          ? idx.assetDiscovery
          : source.id === 'artexpot'
            ? idx.artexPot
            : source.id === 'ai-honeypot'
              ? idx.aiHoneypot
              : source.id === 'offensive-agency'
                ? idx.offensiveAgency
                : source.id === 'scanmalware'
                  ? idx.scanmalware
                  : source.id === 'vulnlookup-ndaal'
                    ? idx.vulnlookup
                    : source.id === 'offensive-ai-intel'
                      ? idx.offensiveAiIntel
                      : source.id === 'osint-link'
                        ? idx.osintLink
                        : source.id === 'maxintel'
                          ? idx.maxintel
                          : source.id === 'aitmpl'
                            ? idx.aitmpl
                            : source.id === 'hackllm'
                              ? idx.hackllm
                              : source.id === 'artex-sh'
                                ? idx.artexSh
                                : null;
      return untrustedToolResult({ source, section });
    }
  );

  h.tools(
    'rs_list_asset_discovery',
    'Search the CC0 Awesome Asset Discovery mirror (~89 tools in 13 categories: subdomain, port scanning, cloud buckets, leaks…). Names, URLs and short descriptions.',
    {
      category: z.string().optional().describe('Category, e.g. "Domain / Subdomain Discovery"'),
      q: z.string().optional().describe('Keyword across name, URL and description'),
      limit: z.number().int().min(1).max(200).optional().describe('Max entries (default 100)'),
    },
    async ({ category, q, limit }) => {
      const idx = await loadReconSourcesIndex(ASSETS);
      const entries = filterNamedLinks(idx.assetDiscovery.entries, { category, q, limit: limit ?? 100 });
      return untrustedToolResult({
        total: idx.counts.assetDiscoveryEntries,
        categories: idx.assetDiscovery.categories,
        returned: entries.length,
        entries,
      });
    }
  );

  h.tools(
    'rs_recent_detections',
    'Recent AI-honeypot detections (reworr): which AI hacking agents the public honeypots caught, with date and a one-line summary. From the upstream Atom feed.',
    { limit: z.number().int().min(1).max(50).optional().describe('Max detections (default 20)') },
    async ({ limit }) => {
      const idx = await loadReconSourcesIndex(ASSETS);
      return untrustedToolResult({
        feedUrl: idx.aiHoneypot.feedUrl,
        detections: idx.aiHoneypot.detections.slice(0, limit ?? 20),
      });
    }
  );

  h.tools(
    'rs_stats',
    'Counts for the recon-sources vertical: sources by access mode, mirrored entries per source, and live-API endpoint catalogs.',
    {},
    async () => {
      const idx = await loadReconSourcesIndex(ASSETS);
      return untrustedToolResult({
        counts: idx.counts,
        generatedAt: idx.generatedAt,
        cache: reconSourcesCacheStats(),
      });
    }
  );

  // ── Vulnology (vulnology_*) — PolyForm Noncommercial: metadata + deep links
  // only. No Lean source or upstream prose is returned.
  h.tools(
    'vulnology_list_weaknesses',
    'List CWE weaknesses from the Vulnology Lean 4 formalisation mirror (id, name, abstraction, status, formalized flag, clause/theorem/boundary counts). Filter by keyword, abstraction, status or formalized. Each row deep-links the upstream Lean module and the Cyber platform.',
    {
      q: z.string().optional().describe('CWE id or weakness name keyword'),
      abstraction: z.string().optional().describe('Base | Variant | Composite'),
      status: z.string().optional().describe('Stable | Draft | Deprecated'),
      formalized: z.boolean().optional().describe('Only formally defined weaknesses'),
      limit: z.number().int().min(1).max(500).optional().describe('Max rows (default 100)'),
    },
    async ({ q, abstraction, status, formalized, limit }) => {
      const idx = await loadVulnologyIndex(ASSETS);
      const rows = filterVulnologyWeaknesses(idx, { q, abstraction, status, formalized, limit: limit ?? 100 });
      return untrustedToolResult({ total: idx.weaknessIndex.length, returned: rows.length, weaknesses: rows });
    }
  );

  h.tools(
    'vulnology_get_weakness',
    'Metadata for one formalized CWE weakness: clause kinds, model/theorem identifiers, counterexample boundary count, module path and upstream links. No Lean source or upstream prose is included.',
    { id: z.string().describe('CWE id (e.g. CWE-284 or 284)') },
    async ({ id }) => {
      const idx = await loadVulnologyIndex(ASSETS);
      const row = getVulnologyWeaknessFromIndex(idx, id);
      if (!row) return untrustedToolResult({ error: 'weakness_not_found', id });
      return untrustedToolResult({ weakness: row, documented: idx.documented, licence: idx.upstream.licence });
    }
  );

  h.tools(
    'vulnology_stats',
    'Corpus + cache stats for the Vulnology mirror: formalized weaknesses, parent proofs, catalogue entries/views, Lean module counts, catalogue version and licence.',
    {},
    async () => {
      const idx = await loadVulnologyIndex(ASSETS);
      return untrustedToolResult({
        counts: idx.counts,
        upstream: idx.upstream,
        cache: vulnologyCacheStats(),
      });
    }
  );

  // ── ARTEX Intel (artex_intel_*) — MIT-licensed IOC lookup from
  // intel-sauron-ai/artex_intel. Matches are investigative leads, never a
  // blocklist verdict, and rows keep their original source citations.
  h.tools(
    'artex_intel_search',
    'Search the ARTEX Intel IOC feed (intel-sauron-ai/artex_intel, MIT): 3,500+ exact indicators from public ARTEX reporting. Filter by keyword, IOC type, priority (P1/P2/P3), source id or ATT&CK technique. A match is a lead for investigation, not a blocklist verdict.',
    {
      q: z.string().optional().describe('Indicator, context, technique or source keyword'),
      type: z.string().optional().describe('ipv4 | ipv6 | domain | md5 | sha1 | sha256 | user_agent | app_id'),
      priority: z.string().optional().describe('P1 | P2 | P3'),
      source: z.string().optional().describe('Source id from the register (e.g. SIG, TAL, RL)'),
      attack: z.string().optional().describe('ATT&CK technique id or prefix (e.g. T1071)'),
      limit: z.number().int().min(1).max(2000).optional().describe('Max rows (default 100)'),
      offset: z.number().int().min(0).optional().describe('Row offset'),
    },
    async ({ q, type, priority, source, attack, limit, offset }) => {
      const rows = await loadArtexIntelIocs(ASSETS);
      const iocs = filterArtexIntelIocs(rows, {
        q,
        type,
        priority,
        source,
        attack,
        limit: limit ?? 100,
        offset: offset ?? 0,
      });
      const idx = await loadArtexIntelIndex(ASSETS);
      return untrustedToolResult({
        total: rows.length,
        returned: iocs.length,
        caveat: idx?.upstream.caveat ?? 'A match is a lead for investigation, not a blocklist verdict.',
        iocs,
      });
    }
  );

  h.tools(
    'artex_intel_lookup',
    'Exact-value lookup in the ARTEX Intel IOC feed. Returns every matching indicator row with priority, context, ATT&CK techniques and source citations. A match is a lead, not a blocklist verdict.',
    { value: z.string().min(1).describe('Exact indicator value (IP, domain, hash, user agent or app id)') },
    async ({ value }) => {
      const rows = await loadArtexIntelIocs(ASSETS);
      const matches = lookupArtexIntelIndicator(rows, value);
      const idx = await loadArtexIntelIndex(ASSETS);
      return untrustedToolResult({
        value,
        match: matches.length > 0,
        count: matches.length,
        caveat: idx?.upstream.caveat ?? 'A match is a lead for investigation, not a blocklist verdict.',
        matches,
      });
    }
  );

  h.tools(
    'artex_intel_stats',
    'Corpus stats for the ARTEX Intel IOC feed: counts by type, priority and source, ATT&CK techniques covered, coverage snapshot, source register and upstream licence/refresh facts.',
    {},
    async () => {
      const idx = await loadArtexIntelIndex(ASSETS);
      if (!idx) return untrustedToolResult({ error: 'manifest_unavailable' });
      return untrustedToolResult({
        stats: idx.stats,
        coverage: idx.coverage,
        upstream: idx.upstream,
        cache: artexIntelCacheStats(),
      });
    }
  );

  // ── AdversaryGraph / 1200km (ag_*) — metadata-only reference mirror.
  // No reuse licence upstream: factual metadata + deep links only.
  h.tools(
    'ag_profile',
    'Metadata-only profile of AdversaryGraph, Threat Matrix (AdversaryGraph Light) and the 1200km CTI research site: versions, licence, public vs self-hosted capability lists and canonical links. No upstream code or prose is reproduced.',
    {},
    async () => {
      const idx = await loadAdversaryGraphIndex(ASSETS);
      if (!idx) return untrustedToolResult({ error: 'manifest_unavailable' });
      return untrustedToolResult({
        site: idx.site,
        adversarygraph: idx.adversarygraph,
        threatMatrix: idx.threatMatrix,
        portfolio: idx.portfolio,
        upstream: idx.upstream,
      });
    }
  );

  h.tools(
    'ag_research',
    'List or search the 1200km CTI research index: selected research cards, docs, repos and guide sections. Metadata and deep links only.',
    {
      kind: z.string().optional().describe('research | guides | docs | repos (default research)'),
      q: z.string().optional().describe('Keyword filter'),
      section: z.string().optional().describe('Guide section (guides only)'),
      limit: z.number().int().min(1).max(200).optional().describe('Max rows (default 50)'),
    },
    async ({ kind, q, section, limit }) => {
      const idx = await loadAdversaryGraphIndex(ASSETS);
      if (!idx) return untrustedToolResult({ error: 'manifest_unavailable' });
      const max = limit ?? 50;
      const k = (kind || 'research').toLowerCase();
      if (k === 'guides') {
        const rows = filterAdversaryGraphGuides(idx, { section, q }).slice(0, max);
        return untrustedToolResult({ kind: 'guides', total: idx.guides.length, returned: rows.length, rows });
      }
      if (k === 'docs' || k === 'repos') {
        const rows = (k === 'docs' ? idx.docs : idx.repos).slice(0, max);
        return untrustedToolResult({ kind: k, total: (k === 'docs' ? idx.docs : idx.repos).length, returned: rows.length, rows });
      }
      const rows = filterAdversaryGraphResearch(idx, q).slice(0, max);
      return untrustedToolResult({ kind: 'research', total: idx.research.length, returned: rows.length, rows });
    }
  );

  h.tools(
    'ag_stats',
    'Counts and cache stats for the 1200km / AdversaryGraph metadata mirror plus the licence boundary.',
    {},
    async () => {
      const idx = await loadAdversaryGraphIndex(ASSETS);
      if (!idx) return untrustedToolResult({ error: 'manifest_unavailable' });
      return untrustedToolResult({
        counts: idx.counts,
        latestRelease: idx.adversarygraph.latestRelease,
        generatedAt: idx.generatedAt,
        licenceBoundary: idx.upstream.siteLicense,
        cache: adversaryGraphCacheStats(),
      });
    }
  );

  // ── Darkus (darkus_*) — clear-web Ahmia reads are live; onion engines are
  // live-only deep links because Workers cannot open a Tor SOCKS circuit.
  h.tools(
    'darkus_engines',
    'Catalog of the four Darkus search engines (Ahmia clear web + three onion engines), their selectors and access mode, the Ahmia MD5 banned-list endpoint and the supported commands. Onion engines require a local Tor circuit.',
    {},
    async () =>
      untrustedToolResult({
        engines: DARKUS_ENGINES,
        blacklist: DARKUS_BLACKLIST,
        commands: DARKUS_COMMANDS,
        stats: darkusStats(),
      })
  );

  h.tools(
    'darkus_search',
    'Search Ahmia’s public clear-web index for onion links (title, address, description, timestamp, MD5). Onion engines return a liveOnly deep link rather than fetching. Read-only GET; addresses are plain text, not endorsements.',
    {
      engine: z.string().describe('ahmia (live) | ahmia-onion | torch | notevil'),
      query: z.string().min(1).max(200).describe('Search term'),
      days: z.string().optional().describe('Ahmia window: 1 | 7 | 30 | all (default 7)'),
    },
    async ({ engine, query, days }) => {
      const definition = DARKUS_ENGINES.find((e) => e.id === engine);
      if (!definition) return untrustedToolResult({ error: 'unknown_engine', engine });
      const url = searchUrlFor(engine, query, days ?? '7');
      if (!url) {
        return untrustedToolResult({
          engine,
          liveOnly: true,
          reason: definition.note ?? 'Requires a local Tor SOCKS circuit; Workers cannot egress via Tor.',
          deepLink: definition.searchTemplate.replace('{q}', encodeURIComponent(query)).replace('{d}', days ?? '7'),
        });
      }
      try {
        const res = await fetch(url, {
          headers: { 'User-Agent': 'pranithjain-darkus-mcp/1.0', Accept: 'text/html' },
          signal: AbortSignal.timeout(10_000),
        });
        if (!res.ok) return untrustedToolResult({ error: 'upstream_error', status: res.status });
        const results = parseEngineResults(engine, await res.text()).slice(0, 100);
        return untrustedToolResult({ engine, query, count: results.length, results });
      } catch (e) {
        return untrustedToolResult({
          error: e instanceof Error && e.name === 'AbortError' ? 'upstream_timeout' : 'upstream_unreachable',
        });
      }
    }
  );

  h.tools(
    'darkus_blacklist',
    'Check a URL’s MD5 against Ahmia’s public banned list. A hit is a reputation signal, not a verdict about site safety; an unavailable upstream is reported as unknown, never clean.',
    { url: z.string().min(1).max(500).describe('URL to check (http/https or .onion)') },
    async ({ url }) => {
      const hash = md5Hex(url);
      try {
        const res = await fetch(DARKUS_BLACKLIST.clearnet, {
          headers: { 'User-Agent': 'pranithjain-darkus-mcp/1.0', Accept: 'text/plain' },
          signal: AbortSignal.timeout(10_000),
        });
        if (!res.ok) return untrustedToolResult({ url, hash, listed: null, unavailable: true, status: res.status });
        return untrustedToolResult({
          url,
          hash,
          listed: isBanned(await res.text(), hash),
          note: DARKUS_BLACKLIST.note,
        });
      } catch (e) {
        return untrustedToolResult({
          url,
          hash,
          listed: null,
          unavailable: true,
          reason: e instanceof Error ? e.message : 'fetch failed',
        });
      }
    }
  );

  // OWASP GenAI Threat Intelligence Initiative — public STIX 2.1 feed.
  h.tools(
    'ai_cti_list_actors',
    'List AI-threat actors from the OWASP GenAI Threat Intelligence Initiative STIX feed (162 actors). Category A = actors using AI to attack; Category B = actors attacking AI systems. Filter by category or name.',
    {
      category: z.enum(['A', 'B']).optional().describe('AI-CTI category A (using AI) or B (attacking AI)'),
      q: z.string().optional().describe('Name or STIX id keyword'),
      limit: z.number().int().min(1).max(200).optional().describe('Max actors (default 100)'),
    },
    async ({ category, q, limit }) => {
      const idx = await loadAiCtiIndex(ASSETS);
      const actors = filterAiCtiRows(idx.actors, { category, q, limit: limit ?? 100 });
      return untrustedToolResult({
        total: idx.counts.actors,
        returned: actors.length,
        categories: { A: idx.counts.categoryA, B: idx.counts.categoryB },
        actors,
      });
    }
  );

  h.tools(
    'ai_cti_stats',
    'Counts for the OWASP GenAI STIX 2.1 mirror: objects, actors, techniques, indicators, relationships and category split.',
    {},
    async () => {
      const idx = await loadAiCtiIndex(ASSETS);
      return untrustedToolResult({ counts: idx.counts, generatedAt: idx.generatedAt, license: idx.license });
    }
  );

  // PRTF — Physical Red Team Framework (CC BY 4.0), metadata mirror.
  h.tools(
    'prtf_list_techniques',
    'List the 108 techniques of PRTF (Physical Red Team Framework, CC BY 4.0) across 9 tactics — reconnaissance, evasion, lockpicking, bypass, wireless/RF, social engineering, implants, exfiltration, persistence. Filter by tactic or keyword. Every record links upstream.',
    {
      tactic: z.string().optional().describe('Tactic id or name, e.g. PRTF-4 or "Social Engineering"'),
      q: z.string().optional().describe('Keyword across id, name and summary'),
      limit: z.number().int().min(1).max(200).optional().describe('Max techniques (default 100)'),
    },
    async ({ tactic, q, limit }) => {
      const idx = await loadPrtfIndex(ASSETS);
      const techniques = filterPrtfTechniques(idx, { tactic, q, limit: limit ?? 100 });
      return untrustedToolResult({
        total: idx.counts.techniques,
        returned: techniques.length,
        license: idx.license,
        techniques,
      });
    }
  );

  h.tools(
    'prtf_get_technique',
    'Return one PRTF technique: full description, tools, related technique chain and blue-team detections/countermeasures.',
    { id: z.string().describe('Technique id, e.g. PRTF-1.01') },
    async ({ id }) => {
      const idx = await loadPrtfIndex(ASSETS);
      const body = await getPrtfTechnique(ASSETS, id);
      if (!body)
        return untrustedToolResult({ error: 'not_found', id, hint: `Valid ids look like ${idx.techniques[0]?.id}` });
      return untrustedToolResult(body);
    }
  );

  // BlueTeam-Tools — metadata-only blue-team catalog (no reuse licence).
  h.tools(
    'btt_list_tools',
    'List 75 blue-team tools across 13 categories from A-poc/BlueTeam-Tools (network discovery, threat hunting, security monitoring, forensics, incident response). Metadata only: names, one-line summaries and public links; every record deep-links upstream. Filter by category or keyword.',
    {
      category: z.string().optional().describe('Category name or slug, e.g. "Threat Hunting" or "threat-hunting"'),
      q: z.string().optional().describe('Keyword across name, summary and category'),
      linked: z.boolean().optional().describe('Only tools with a public destination URL'),
      limit: z.number().int().min(1).max(200).optional().describe('Max tools (default 100)'),
    },
    async ({ category, q, linked, limit }) => {
      const idx = await loadBttIndex(ASSETS);
      const tools = filterBttTools(idx, { category, q, linked, limit: limit ?? 100 });
      return untrustedToolResult({
        total: idx.counts.tools,
        returned: tools.length,
        categories: idx.counts.categories,
        license: idx.license,
        tools,
      });
    }
  );

  h.tools('btt_stats', 'Counts and cache state for the BlueTeam-Tools metadata mirror.', {}, async () => {
    const idx = await loadBttIndex(ASSETS);
    return untrustedToolResult({ counts: idx.counts, categories: idx.categories, cache: bttCacheStats() });
  });

  // MalwareMustDie (MMD) shared codes & tools catalog
  // (github.com/unixfreaxjp/malwaremustdie): 228 malware-analysis files
  // across 12 language categories + recent commit activity feed.

  h.tools(
    'mmd_list_tools',
    'List tools & scripts from the MalwareMustDie (MMD) shared codes repository (228 files across Python/Bash/Perl/C/radare2/…). Filter by category (language directory), kind (script/source/doc/webtool/binary), file extension, or keyword. Every entry deep-links the upstream file.',
    {
      category: z
        .string()
        .optional()
        .describe(
          'Language dir: Python, Bash, Perl, Clang, Autoit, batch, HTML, etc, radare2stuff, radare2test, slides, wiki'
        ),
      kind: z.string().optional().describe('script, source, doc, webtool, slides, archive, binary, image, resource'),
      ext: z.string().optional().describe('File extension, e.g. sh, py, pl, c'),
      keyword: z.string().optional().describe('Substring match against the repo path'),
      limit: z.number().int().min(1).max(250).optional().describe('Max files (default 50, capped at 250)'),
    },
    async ({ category, kind, ext, keyword, limit }) => {
      const idx = await loadMmdIndex(ASSETS);
      const tools = listMmdTools(idx, { category, kind, ext, keyword, limit: limit ?? 50 });
      return untrustedToolResult({
        total: idx.counts.files,
        returned: tools.length,
        lastCommit: idx.lastCommit,
        source: idx.source,
        license: idx.license,
        tools,
      });
    }
  );

  h.tools(
    'mmd_get_category',
    'Return one MMD category (language directory) with its full file listing and sizes. Use mmd_list_tools or mmd_stats to discover categories.',
    {
      category: z.string().describe('e.g. "Python", "Bash", "radare2stuff".'),
    },
    async ({ category }) => {
      const body = await getMmdCategory(ASSETS, category);
      if (!body) {
        return untrustedToolResult({
          error: 'category_not_found',
          category,
          hint: 'Categories: Python, Bash, Perl, Clang, Autoit, batch, HTML, etc, radare2stuff, radare2test, slides, wiki.',
        });
      }
      return untrustedToolResult(body);
    }
  );

  h.tools(
    'mmd_recent_activity',
    'Return recent MMD upstream commits (activity feed) plus repository counts. The manifest rebuilds weekly, so new upstream pushes surface here.',
    {},
    async () => {
      const idx = await loadMmdIndex(ASSETS);
      const commits = await loadMmdCommits(ASSETS);
      return untrustedToolResult({
        counts: idx.counts,
        lastCommit: idx.lastCommit,
        source: idx.source,
        sourceUrl: idx.sourceUrl,
        license: idx.license,
        commits: commits?.commits ?? idx.recentCommits,
        cache: mmdCacheStats(),
      });
    }
  );

  // ── RansomScope — TLP:CLEAR STIX/TAXII mirror ────────────────────
  // ransomware.live-restricted records are withheld by the producer; only
  // attribution-preserving, freely redistributable objects are served here.
  h.tools(
    'rsc_list_groups',
    'List ransomware threat-actor groups from the RansomScope TLP:CLEAR STIX bundle (14 actor/intrusion-set objects). Filter by keyword. Every group deep-links its upstream profile.',
    {
      keyword: z.string().optional().describe('Substring match on name, slug, aliases, description'),
      limit: z.number().int().min(1).max(100).optional(),
    },
    async ({ keyword, limit }) => {
      const rows = filterRscRows(await loadRscGroups(ASSETS), { q: keyword, limit: limit ?? 50 }, [
        'name',
        'slug',
        'aliases',
        'description',
      ]);
      return untrustedToolResult({ source: 'https://ransomscope.com', returned: rows.length, groups: rows });
    }
  );
  h.tools(
    'rsc_get_group',
    'Return one RansomScope ransomware group by slug, STIX id or name.',
    { slug: z.string().describe('e.g. "play", "lockbit", a STIX id or the exact name') },
    async ({ slug }) => {
      const group = getRscGroup(await loadRscGroups(ASSETS), slug);
      return untrustedToolResult(group ?? { error: 'group_not_found', slug });
    }
  );
  h.tools(
    'rsc_list_iocs',
    'List IOCs from the RansomScope TLP:CLEAR bundle (SHA-256/SHA-1/MD5 hashes, IPs, domains, URLs from abuse.ch ThreatFox). Filter by type, group or keyword.',
    {
      ioc_type: z.string().optional().describe('sha256, sha1, md5, ip, domain, url'),
      group: z.string().optional().describe('Attributed group name (substring)'),
      keyword: z.string().optional(),
      limit: z.number().int().min(1).max(200).optional(),
    },
    async ({ ioc_type, group, keyword, limit }) => {
      const rows = filterRscRows(
        await loadRscIocs(ASSETS),
        {
          q: keyword,
          type: ioc_type,
          group,
          limit: limit ?? 50,
        },
        ['type', 'value', 'groupName']
      );
      return untrustedToolResult({ source: 'https://ransomscope.com/iocs', returned: rows.length, iocs: rows });
    }
  );
  h.tools(
    'rsc_list_cves',
    'List CVEs from the RansomScope TLP:CLEAR bundle (NVD/CISA KEV metadata). Filter by keyword (id, vendor, product) with limit/offset.',
    {
      keyword: z.string().optional(),
      limit: z.number().int().min(1).max(200).optional(),
      offset: z.number().int().min(0).optional(),
    },
    async ({ keyword, limit, offset }) => {
      const rows = filterRscRows(
        await loadRscCves(ASSETS),
        {
          q: keyword,
          limit: limit ?? 50,
          offset: offset ?? 0,
        },
        ['cveId', 'vendor', 'product', 'description']
      );
      return untrustedToolResult({ source: 'https://ransomscope.com/cves', returned: rows.length, cves: rows });
    }
  );
  h.tools(
    'rsc_list_detections',
    'List detection rules from the RansomScope TLP:CLEAR bundle (KQL/Sigma/YARA/SPL). Filter by rule type, group or keyword.',
    {
      rule_type: z.string().optional().describe('kql, sigma, yara, spl'),
      group: z.string().optional(),
      keyword: z.string().optional(),
      limit: z.number().int().min(1).max(200).optional(),
    },
    async ({ rule_type, group, keyword, limit }) => {
      const rows = filterRscRows(
        await loadRscDetections(ASSETS),
        {
          q: keyword,
          ruleType: rule_type,
          group,
          limit: limit ?? 50,
        },
        ['name', 'ruleType', 'groupName']
      );
      return untrustedToolResult({
        source: 'https://ransomscope.com/detections',
        returned: rows.length,
        detections: rows,
      });
    }
  );
  h.tools(
    'rsc_stats',
    'Counts, licence and upstream source policy for the RansomScope mirror, plus cache state. Use it to confirm restricted-source records are withheld.',
    {},
    async () => {
      const idx = await loadRansomScopeIndex(ASSETS);
      return untrustedToolResult({
        counts: idx.counts,
        licence: idx.upstream.licence,
        sourcePolicy: idx.upstream.sourcePolicy,
        notes: idx.notes,
        cache: ransomScopeCacheStats(),
      });
    }
  );

  // ── BreachHouse — public-HTML metadata mirror ────────────────────
  // All rights reserved upstream: factual metadata + deep links only.
  h.tools(
    'bh_list_victims',
    'List ransomware victims mirrored from breach.house public victim tracker (target, actor, country, sector, discovery date, leak status). Filter by keyword, group, country or leak status.',
    {
      keyword: z.string().optional(),
      group: z.string().optional(),
      country: z.string().optional(),
      leak_status: z.string().optional().describe('leaked, pending, deleted'),
      limit: z.number().int().min(1).max(200).optional(),
    },
    async ({ keyword, group, country, leak_status, limit }) => {
      const rows = filterBhRows(await loadBhVictims(ASSETS), {
        q: keyword,
        group,
        country,
        leakStatus: leak_status,
        limit: limit ?? 50,
      });
      return untrustedToolResult({ source: 'https://breach.house', returned: rows.length, victims: rows });
    }
  );
  h.tools(
    'bh_list_groups',
    'List ransomware threat-actor groups from the breach.house public group index with target counts and last-seen dates.',
    { keyword: z.string().optional(), limit: z.number().int().min(1).max(200).optional() },
    async ({ keyword, limit }) => {
      const rows = filterBhRows(await loadBhGroups(ASSETS), { q: keyword, limit: limit ?? 100 }, ['name', 'slug']);
      return untrustedToolResult({ source: 'https://breach.house/groups', returned: rows.length, groups: rows });
    }
  );
  h.tools(
    'bh_list_breaches',
    'List data breaches mirrored from breach.house public breach tracker (target, source, country, discovery date, leak status).',
    {
      keyword: z.string().optional(),
      group: z.string().optional(),
      country: z.string().optional(),
      leak_status: z.string().optional(),
      limit: z.number().int().min(1).max(200).optional(),
    },
    async ({ keyword, group, country, leak_status, limit }) => {
      const breachRows = filterBhRows(await loadBhBreaches(ASSETS), {
        q: keyword,
        group,
        country,
        leakStatus: leak_status,
        limit: limit ?? 50,
      });
      return untrustedToolResult({
        source: 'https://breach.house/all_breaches',
        returned: breachRows.length,
        breaches: breachRows,
      });
    }
  );
  h.tools(
    'bh_list_countries',
    'List countries with per-type attack counts mirrored from breach.house public country index. Use code= for one country report.',
    {
      code: z.string().optional().describe('ISO-2 code, e.g. US'),
      keyword: z.string().optional(),
      limit: z.number().int().min(1).max(300).optional(),
    },
    async ({ code, keyword, limit }) => {
      const countries = await loadBhCountries(ASSETS);
      if (code) {
        const one = getBhCountry(countries, code);
        return untrustedToolResult(one ?? { error: 'country_not_found', code });
      }
      const rows = filterBhRows(countries, { q: keyword, limit: limit ?? 100 }, ['code', 'name']);
      return untrustedToolResult({ source: 'https://breach.house/countries', returned: rows.length, countries: rows });
    }
  );
  h.tools(
    'bh_stats',
    'Counts, licence and cache state for the BreachHouse metadata mirror. The upstream JSON API is disallowed by robots.txt and is never called.',
    {},
    async () => {
      const idx = await loadBreachHouseIndex(ASSETS);
      return untrustedToolResult({
        counts: idx.counts,
        licence: idx.upstream.licence,
        apiAccess: idx.upstream.apiAccess,
        notes: idx.notes,
        cache: breachHouseCacheStats(),
      });
    }
  );

  // ── AAD tools — ThreatDefence agentic attack detections ─────────
  h.tools(
    'aad_list_frameworks',
    'List AI-agent attack frameworks covered by ThreatDefence Agentic Attack Detections (MIT): 82 frameworks with KQL hunts, Sigma, Suricata, YARA, indicator counts and the reported in-the-wild use. Filter by keyword or minimum rule/indicator counts.',
    {
      keyword: z.string().optional().describe('Substring match against name, slug, description and reported use'),
      min_indicators: z.number().int().min(0).optional().describe('Minimum sourced indicator count'),
      min_rules: z.number().int().min(0).optional().describe('Minimum combined hunt/rule count'),
      limit: z.number().int().min(1).max(200).optional().describe('Max rows (default 50, capped at 200)'),
    },
    async ({ keyword, min_indicators, min_rules, limit }) => {
      const idx = await loadAadIndex(ASSETS);
      const rows = filterAadFrameworks(idx.frameworks, {
        keyword,
        minIndicators: min_indicators,
        minRules: min_rules,
        limit: limit ?? 50,
      });
      return untrustedToolResult({
        total: idx.frameworks.length,
        returned: rows.length,
        source: idx.source,
        license: idx.license,
        frameworks: rows,
      });
    }
  );

  h.tools(
    'aad_get_framework',
    'Return one agentic attack framework: coverage counts, ATT&CK techniques with rule-count scores, sourced indicators (value, confidence, context, publication) and an upstream deep link. Use aad_list_frameworks first to discover slugs.',
    { slug: z.string().describe('Framework slug, e.g. "artex", "cairn", "pentagi".') },
    async ({ slug }) => {
      const body = await getAadFramework(ASSETS, slug);
      if (!body)
        return untrustedToolResult({
          error: 'framework_not_found',
          slug,
          hint: 'Call aad_list_frameworks to see available slugs.',
        });
      return untrustedToolResult(body);
    }
  );

  h.tools(
    'aad_list_indicators',
    'Search the sourced indicator set (1,800+ values across 16 IOC types: user_agent, ipv4, domain, url, sha256, file_path, uri_string, docker_image, favicon_mmh3, etc). Each row carries confidence, context, source publication and the framework it belongs to.',
    {
      type: z.string().optional().describe('IOC type, e.g. user_agent, ipv4, domain, sha256'),
      framework: z.string().optional().describe('Framework slug filter'),
      keyword: z.string().optional().describe('Substring match against value, context and source'),
      limit: z.number().int().min(1).max(500).optional().describe('Max rows (default 50, capped at 500)'),
    },
    async ({ type, framework, keyword, limit }) => {
      const items = await filterAadIndicators(ASSETS, { type, framework, keyword, limit: limit ?? 50 });
      return untrustedToolResult({
        returned: items.length,
        source: 'ThreatDefence/agentic-attack-detections',
        indicators: items,
      });
    }
  );

  h.tools(
    'aad_attack_coverage',
    'Return the consolidated ATT&CK Navigator layer: 124 techniques scored by how many rules name each one, with the rule descriptions in the comments. Identifies which attacker techniques are best covered by agentic attack detections.',
    {},
    async () => {
      const layer = await loadAadAttack(ASSETS);
      return untrustedToolResult(layer ?? { error: 'attack_layer_not_found' });
    }
  );

  h.tools(
    'aad_stats',
    'Return Agentic Attack Detections corpus stats (frameworks, indicators by type, ATT&CK techniques, shared behavior/general rule inventory) and cache state.',
    {},
    async () => {
      const idx = await loadAadIndex(ASSETS);
      return untrustedToolResult({
        source: idx.source,
        sourceUrl: idx.sourceUrl,
        license: idx.license,
        stats: idx.stats,
        indicatorTypes: idx.indicatorTypes,
        cache: aadCacheStats(),
      });
    }
  );

  // ── ART tools — Atomic Red Team ─────────────────────────────────
  h.tools(
    'art_list_techniques',
    'List Atomic Red Team ATT&CK techniques (353 techniques, ~1,950 tests) as presented by atomicredteam.io. Filter by platform (windows/linux/macos/...), executor type (powershell/sh/bash/command_prompt/manual), subtechnique flag, minimum test count or keyword.',
    {
      keyword: z.string().optional().describe('Substring match against technique id and display name'),
      platform: z.string().optional().describe('e.g. windows, linux, macos, containers, office-365, iaas:aws'),
      executor: z.string().optional().describe('powershell, sh, bash, command_prompt, manual'),
      subtechnique: z.boolean().optional().describe('Only sub-techniques (id contains a dot)'),
      min_tests: z.number().int().min(0).optional().describe('Minimum number of atomic tests'),
      limit: z.number().int().min(1).max(400).optional().describe('Max rows (default 50, capped at 400)'),
    },
    async ({ keyword, platform, executor, subtechnique, min_tests, limit }) => {
      const idx = await loadArtIndex(ASSETS);
      const rows = filterArtTechniques(idx.techniques, {
        keyword,
        platform,
        executor,
        subtechnique,
        minTests: min_tests,
        limit: limit ?? 50,
      });
      return untrustedToolResult({
        total: idx.techniques.length,
        returned: rows.length,
        source: idx.source,
        license: idx.license,
        techniques: rows,
      });
    }
  );

  h.tools(
    'art_get_technique',
    'Return one Atomic Red Team technique with its test metadata: test names, GUIDs, plain descriptions, supported platforms, executor type and elevation flag, input argument names and dependency counts. Raw commands are not vendored; every test deep-links upstream. Use art_list_techniques first to discover ids.',
    {
      id: z
        .string()
        .regex(/^T\d{4}(\.\d{3})?$/)
        .describe('ATT&CK technique id, e.g. "T1059.001".'),
    },
    async ({ id }) => {
      const body = await getArtTechnique(ASSETS, id.toUpperCase());
      if (!body)
        return untrustedToolResult({
          error: 'technique_not_found',
          id,
          hint: 'Call art_list_techniques to see available ids.',
        });
      return untrustedToolResult(body);
    }
  );

  h.tools(
    'art_stats',
    'Return Atomic Red Team catalog stats: techniques, tests, platform and executor breakdowns, plus cache state.',
    {},
    async () => {
      const idx = await loadArtIndex(ASSETS);
      return untrustedToolResult({
        source: idx.source,
        sourceUrl: idx.sourceUrl,
        siteUrl: idx.siteUrl,
        license: idx.license,
        stats: idx.stats,
        platformCounts: idx.platformCounts,
        executorCounts: idx.executorCounts,
        cache: artCacheStats(),
      });
    }
  );

  // ── Denali tools ────────────────────────────────────────────────
  // Evidence-led AI security reference (transilienceai/denali,
  // Apache-2.0): 9 deterministic issue/detection rules, 16-kind asset
  // taxonomy, 38 ADR/guide docs, plus stateless sliding-window checks
  // over caller-supplied activity JSON (no Postgres, no credentials).

  h.tools(
    'denali_list_rules',
    'List the 9 deterministic Denali correlation rules (3 issue + 6 runtime detection) with exact UIDs, thresholds, and evidence bounds. Filter by kind or keyword.',
    {
      kind: z.enum(['issue', 'runtime_detection']).optional().describe('Filter by rule kind'),
      keyword: z.string().optional().describe('Substring match against UID, title, or description'),
      limit: z.number().int().min(1).max(20).optional().describe('Max rules (default 20)'),
    },
    async ({ kind, keyword, limit }) => {
      const data = await loadDenaliRules(ASSETS);
      const rules = listDenaliRules(data, { kind, keyword, limit: limit ?? 20 });
      return untrustedToolResult({ total: data.total, kinds: data.kinds, returned: rules.length, rules });
    }
  );

  h.tools(
    'denali_get_rule',
    'Return the full semantics of one Denali rule: inputs, thresholds/windows/scopes, and what the evidence does NOT prove. Use denali_list_rules first to discover UIDs.',
    {
      uid: z.string().describe('Rule UID, e.g. "DENALI-RUNTIME-ENTRA-FAILURES-001".'),
    },
    async ({ uid }) => {
      const data = await loadDenaliRules(ASSETS);
      const rule = getDenaliRule(data, uid);
      if (!rule) {
        return untrustedToolResult({
          error: 'rule_not_found',
          uid,
          hint: 'Call denali_list_rules to see available UIDs.',
        });
      }
      return untrustedToolResult(rule);
    }
  );

  h.tools(
    'denali_evaluate_activity',
    'Run Denali stateless checks over runtime activity JSON: repeated failed AI sign-ins (≥3/24h per actor+app), high-impact consent grants, retrieval→mutation sequences (5-min window). Proves sequence + identity only — never intent.',
    {
      activities: z
        .array(
          z.object({
            category: z.string(),
            outcome: z.string(),
            occurredAt: z.string(),
            actorUid: z.string().optional(),
            appId: z.string().optional(),
            session: z.string().optional(),
            operation: z.string().optional(),
            scopes: z.array(z.string()).optional(),
          })
        )
        .min(1)
        .max(500)
        .describe(
          'Runtime activities (max 500): category/outcome/occurredAt plus actorUid/appId/session/operation/scopes as applicable'
        ),
    },
    async ({ activities }) => {
      const acts = activities as DenaliActivity[];
      const signins = evaluateFailedSignins(acts);
      const consents = acts
        .map((a) => ({ activity: a, verdict: classifyConsent(a) }))
        .filter((x) => x.verdict.isHighImpactConsent);
      const sequences = evaluateRiskySequences(acts);
      return untrustedToolResult({
        activitiesEvaluated: acts.length,
        findingCount: signins.candidates.length + consents.length + sequences.candidates.length,
        failedSignins: signins,
        highImpactConsents: {
          count: consents.length,
          ruleUid: 'DENALI-RUNTIME-ENTRA-CONSENT-001',
          items: consents.map((x) => ({ operation: x.activity.operation, scopes: x.verdict.highImpactScopes })),
        },
        riskySequences: sequences,
        evidenceNote: 'Sequence and identity only — no claim about intent, permission exercise, or execution.',
      });
    }
  );

  h.tools(
    'denali_list_docs',
    'List the 38 Denali architecture ADRs + guides (onboarding contracts, code-to-cloud, runtime AIDR, hosted multi-tenancy). Filter by kind or keyword.',
    {
      kind: z.enum(['adr', 'guide']).optional().describe('Filter by doc kind'),
      keyword: z.string().optional().describe('Substring match against slug, title, or summary'),
    },
    async ({ kind, keyword }) => {
      const docs = await listDenaliDocs(ASSETS, { kind, keyword });
      return untrustedToolResult({ total: docs.length, docs });
    }
  );

  h.tools(
    'denali_get_doc',
    'Return a verbatim Denali ADR/guide body (markdown): onboarding contracts, correlation semantics, runtime detection design. Use denali_list_docs first to discover slugs.',
    {
      slug: z.string().describe('Doc slug, e.g. "0018-self-service-aws-connections".'),
    },
    async ({ slug }) => {
      const doc = await getDenaliDoc(ASSETS, slug);
      if (!doc) {
        return untrustedToolResult({
          error: 'doc_not_found',
          slug,
          hint: 'Call denali_list_docs to see available slugs.',
        });
      }
      return untrustedToolResult(doc);
    }
  );

  h.tools(
    'denali_stats',
    'Return Denali manifest stats: rule/taxonomy/doc counts, evidence principles, source + license, and edge cache ratios.',
    {},
    async () => {
      const idx = await loadDenaliIndex(ASSETS);
      const tax = await loadDenaliTaxonomy(ASSETS);
      return untrustedToolResult({
        counts: idx.counts,
        assetKinds: tax.assetKinds.map((k) => k.id),
        coverageStates: tax.coverageStates.map((s) => s.id),
        evidencePrinciples: tax.evidencePrinciples,
        source: idx.source,
        sourceUrl: idx.sourceUrl,
        license: idx.license,
        replicatedAt: idx.replicatedAt,
        edgeNote: idx.edgeNote,
        cache: denaliCacheStats(),
      });
    }
  );

  // ── AI Security Playbook tools ────────────────────────────────────
  // Taxonomy layer from aisecurity.zone: 8 system divisions (44 chapters) and
  // 20 risk identifiers (OWASP LLM01-10 + the author's ASI01-10).
  //
  // LICENCE: upstream declares no reuse licence, so this surface is
  // STRUCTURE ONLY — divisions, identifiers, CVE references and deep links.
  // No chapter prose. See scripts/build-ai-playbook.mjs.

  h.tools(
    'ai_playbook_list_layers',
    'List the 8 system divisions of the AI Security Playbook (I model .. VIII governance), with chapter counts and the risk identifiers each division defines.',
    {},
    async () => {
      const layers = await listAiPlaybookLayers(ASSETS);
      return untrustedToolResult({ total: layers.length, layers });
    }
  );

  h.tools(
    'ai_playbook_get_layer',
    'Get one AI Security Playbook division by roman id (I..VIII) or slug, including the risk identifiers it defines.',
    {
      id: z
        .string()
        .describe(
          'Roman numeral (I, II, ... VIII) or slug (model, context, loop, protocol, infra, method, program, govern)'
        ),
    },
    async ({ id }) => {
      const layer = await getAiPlaybookLayer(ASSETS, id);
      if (!layer)
        return untrustedToolResult({
          error: `layer '${id}' not found`,
          valid: ['I', 'II', 'III', 'IV', 'V', 'VI', 'VII', 'VIII'],
        });
      const idx = await loadAiPlaybookIndex(ASSETS);
      return untrustedToolResult({ ...layer, riskIdsDetailed: riskIdsForLayer(idx, layer.id) });
    }
  );

  h.tools(
    'ai_playbook_list_risk_ids',
    'List the 20 AI-security risk identifiers: OWASP Top 10 for LLM Applications (LLM01-LLM10) and the Agentic Security Index (ASI01-ASI10). Filter by scheme or layer, or search by id/name.',
    {
      scheme: z.enum(['owasp-llm', 'agentic-asi']).optional().describe('Filter by taxonomy'),
      layer: z.string().optional().describe('Filter by defining division (I..VIII)'),
      q: z.string().optional().describe('Substring match against id or name'),
      limit: z.number().int().min(1).max(20).optional().describe('Max identifiers (default 20)'),
    },
    async ({ scheme, layer, q, limit }) => {
      const ids = await filterAiPlaybookRiskIds(ASSETS, { scheme, layer, q, limit });
      return untrustedToolResult({ total: ids.length, scope: 'structure-only', riskIds: ids });
    }
  );

  h.tools(
    'ai_playbook_get_risk_id',
    'Get one AI-security risk identifier by id (e.g. LLM01, ASI06), with its name, taxonomy and defining division.',
    { id: z.string().describe('Risk identifier, e.g. LLM01 or ASI06') },
    async ({ id }) => {
      const risk = await getAiPlaybookRiskId(ASSETS, id);
      if (!risk) return untrustedToolResult({ error: `unknown risk identifier '${id}'` });
      return untrustedToolResult(risk);
    }
  );

  h.tools(
    'ai_playbook_cve_refs',
    'CVE references cited by the AI Security Playbook, enriched against our local CISA KEV snapshot so you can see which are known-exploited. Enrichment comes from our own feed, never upstream.',
    {
      kev_only: z.boolean().optional().describe('Only references present in our CISA KEV snapshot'),
    },
    async ({ kev_only }) => {
      const refs = await getAiPlaybookCveRefs(ASSETS);
      const out = kev_only ? refs.filter((r) => r.kev) : refs;
      return untrustedToolResult({
        total: out.length,
        kevMatched: refs.filter((r) => r.kev).length,
        enrichmentSource: 'local CISA KEV snapshot',
        cves: out,
      });
    }
  );

  h.tools(
    'ai_playbook_stats',
    'AI Security Playbook manifest stats: division/chapter/identifier counts, KEV matches, licence scope, and edge cache state.',
    {},
    async () => untrustedToolResult(await aiPlaybookStats(ASSETS))
  );
}
