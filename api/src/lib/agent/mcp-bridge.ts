/**
 * MCP-to-agent bridge.
 *
 * The investigator agent (InvestigatorAgentDO) and the MCP server
 * (DfirMcpServer / DFIR_MCP) are two parallel tool surfaces. The agent
 * builds its own AgentTool[] registry in tools.ts (124 tools, each
 * calling a REST route via self.fetch). The MCP server registers 294
 * tools via this.tools(...) on the DFIR_MCP Durable Object. ~161 MCP
 * tools are invisible to the agent — including every ti_*, si_*,
 * nhi_*, winreg_*, depx_*, traceix, whoxy, breach_vip, and Tor tool.
 *
 * This bridge closes that gap. It generates AgentTool[] entries for
 * the high-value MCP-only tools by calling the same library functions
 * the MCP server uses — no HTTP hop, no auth, same memory space. The
 * agent DO has env.ASSETS (Worker-level binding) so manifest loaders
 * work identically to how the MCP server reads them.
 *
 * Usage in investigator-agent.ts:
 *   const allTools = [
 *     ...buildToolRegistry(this.env.SELF, undefined, { 'x-internal-token': internalToken }),
 *     ...bridgeMcpTools(this.env.ASSETS, this.env as unknown as ApiEnv),
 *   ];
 *
 * The bridge is additive — it only adds tools that are NOT already in
 * the hand-written registry (dedup by name). This keeps the existing
 * tool semantics (caching, timeouts, retry) intact for the 124 tools
 * that already work, and layers in the 155 MCP-only tools on top.
 */
import type { AgentTool } from './types';

// Threat Intel manifest (CVEs, KEV, IOCs, sector briefs, darknet directory)
import {
  loadTiIndex,
  loadKevSnapshot,
  getTiCve,
  getTiIoc,
  getTiSector,
  getTiList,
  filterCves,
  filterIocs,
  filterLists,
  searchListEntries,
  tiCacheStats,
  loadDarknetIndex,
  getDarknetSite,
  getDarknetCategory,
  filterDarknetSites,
  loadThreatClusterIndex,
  getTcCluster,
  getTcVuln,
  getTcExploit,
  loadTcIocs,
  loadTcMispEvents,
  loadTcEntities,
  getTcEntity,
  filterTcClusters,
  filterTcVulns,
  filterTcExploits,
  filterTcVictims,
  filterTcIocs,
  filterTcEntities,
  loadThreaticonIndex,
  getThreaticonActor,
  filterThreaticonActors,
  loadDphishIndex,
  getDphishIndicator,
  filterDphishIndicators,
  loadLivingThreatIndex,
  getLivingThreatIncident,
  filterLivingThreatIncidents,
  loadMaIndex,
  getMaFeed,
  filterMaFeed,
  type TiSeverity,
  type TiIocIndexEntry,
  type TcEntityType,
} from '../threat-intel-manifest';

// Security Investigator manifest (25 skills, 45 KQL queries, 3 automations)
import {
  loadSiIndex,
  getSiSkill,
  getSiQuery,
  getSiAutomation,
  loadDocsIndex,
  getDoc,
  filterSkills,
  filterQueries,
  type SiSkillCategory,
} from '../si-manifest';

// CTI investigation skills (custom methodology playbooks)
import { loadCtiIndex, getCtiSkill, filterCtiSkills, pickCtiSkillForQuery } from '../cti-skills-manifest';

// WinReg manifest (292 Windows registry forensic artifacts)
import { loadWinRegIndex, getWinRegArtifact, filterArtifacts } from '../winreg-manifest';

// CAIRN (Cisco-Talos cognitive artifact intel, MIT): tiered YARA rules + scan engine
import {
  loadCairnIndex,
  listCairnRules,
  getCairnRule,
  listCairnFamilies,
  getCairnFamily,
  loadCairnFilters,
  filterCairnFilters,
  scanCairnText,
  cairnCacheStats,
} from '../cairn-manifest';

// NOVA (prompt pattern matching, MIT): keyword engine + condition evaluator
import {
  loadNovaIndex,
  listNovaRules,
  getNovaRule,
  loadNovaTaxonomy,
  scanNovaPrompt,
  novaCacheStats,
} from '../nova-manifest';

// ORCA — AI Incident Archive (Continuum-AI-Corp, CC BY 4.0): open database of
// real-world AI agent security incidents with kind/real_harm triage fields.
import {
  loadOrcaIndex,
  filterOrcaIncidents,
  getOrcaIncident,
  loadOrcaStats,
  loadOrcaCommits,
  orcaCacheStats,
} from '../orca-manifest';

// HI / OH / KP — public-site replications (metadata + deep links only).
import { filterHiIncidents, getHiIncident, hiCacheStats, loadHiIndex, loadHiStats } from '../hi-manifest';
import { filterOhHarnesses, getOhHarness, loadOhIndex, loadOhSideFile, ohCacheStats } from '../oh-manifest';
import { filterKpExploits, filterKpTools, getKpFeed, kpCacheStats, loadKpIndex } from '../kp-manifest';

// MMD — MalwareMustDie shared codes & tools catalog (public share).
import { loadMmdIndex, listMmdTools, getMmdCategory, loadMmdCommits, mmdCacheStats } from '../mmd-manifest';
import {
  filterRscRows,
  getRscGroup,
  loadRansomScopeIndex,
  loadRscCves,
  loadRscDetections,
  loadRscGroups,
  loadRscIocs,
  ransomScopeCacheStats,
} from '../ransomscope-manifest';
import {
  filterBhRows,
  getBhCountry,
  loadBhBreaches,
  loadBhCountries,
  loadBhGroups,
  loadBhVictims,
  loadBreachHouseIndex,
  breachHouseCacheStats,
} from '../breachhouse-manifest';
import { loadRulehoundIndex, filterRulehoundRules, getRulehoundRule, rulehoundCacheStats } from '../rulehound-manifest';
import { securityContextQuery, securityContextCacheStats } from '../securitycontext';
import { loadBttIndex, filterBttTools, bttCacheStats } from '../blue-team-tools-manifest';
import { loadPrtfIndex, filterPrtfTechniques, getPrtfTechnique } from '../prtf-manifest';
import { loadAiCtiIndex, filterAiCtiRows } from '../ai-cti-feed-manifest';
import { loadThreatFeedIndex, filterThreatFeeds } from '../threatfeed-manifest';
import { filterNamedLinks, filterReconSources, getReconSource, loadReconSourcesIndex } from '../recon-sources-manifest';
import {
  filterVulnologyWeaknesses,
  getVulnologyWeaknessFromIndex,
  loadVulnologyIndex,
  vulnologyCacheStats,
} from '../vulnology-manifest';
import {
  DARKUS_BLACKLIST,
  DARKUS_COMMANDS,
  DARKUS_ENGINES,
  darkusStats,
  isBanned,
  md5Hex,
  parseEngineResults,
  searchUrlFor,
} from '../darkus';
import {
  artexIntelCacheStats,
  filterArtexIntelIocs,
  loadArtexIntelIndex,
  loadArtexIntelIocs,
  lookupArtexIntelIndicator,
} from '../artex-intel-manifest';
import {
  adversaryGraphCacheStats,
  filterAdversaryGraphGuides,
  filterAdversaryGraphResearch,
  loadAdversaryGraphIndex,
} from '../adversarygraph-manifest';

// AAD — ThreatDefence agentic attack detections (MIT) + ART — Atomic Red Team.
import {
  aadCacheStats,
  filterAadFrameworks,
  filterAadIndicators,
  getAadFramework,
  loadAadAttack,
  loadAadIndex,
} from '../aad-manifest';
import { artCacheStats, filterArtTechniques, getArtTechnique, loadArtIndex } from '../art-manifest';

// Denali (evidence-led AI security, Apache-2.0): rules, taxonomy, stateless checks
import {
  loadDenaliIndex,
  loadDenaliRules,
  listDenaliRules,
  getDenaliRule,
  loadDenaliTaxonomy,
  listDenaliDocs,
  getDenaliDoc,
  evaluateFailedSignins,
  classifyConsent,
  evaluateRiskySequences,
  denaliCacheStats,
  type DenaliActivity,
} from '../denali-manifest';

// Traceix (SHA-256 AV reputation lookup)
import { traceixLookup } from '../traceix';
import { malwareAnalyzerLookup } from '../malwareanalyzer';

// Whoxy (reverse WHOIS)
import { whoxyReverseWhois } from '../whoxy';

// NHI scanner (non-human & agent identity risk tiers + OWASP NHI Top 10)
import {
  parseFleet as nhiParseFleet,
  scan as nhiScanFleet,
  reportToJson as nhiReportJson,
  reportToMarkdown as nhiReportMarkdown,
  catalogSummary as nhiCatalog,
} from '../nhi-scan';

// Social firehose live readers (keyless): Reddit via Arctic Shift archive,
// Telegram channels via tg.i-c-a.su JSON (worker/lib, api symlink).
import { fetchSubredditLive, searchRedditLive } from '../reddit-live';
import { fetchTelegramChannelIca } from '../tg-ica';

// ETDA threat actors (504 APT actors)
import { loadActorIndex, getActor } from '../etda-actors-manifest';
// SigBase (Sigma rules + IOC database)
import {
  loadSigBaseIndex,
  filterYara,
  filterIocs as filterSigBaseIocs,
  getSigBaseYara,
  getSigBaseIoc,
} from '../sigbase-manifest';
// BreachWatch (breach database)
import { loadBwIndex, getBwBreach, filterBreaches } from '../breach-watch-manifest';
// Campaigns manifest
import { loadCampaignsIndex, listCampaigns, getCampaign } from '../campaigns-manifest';
// Reports manifest
import { loadReportsIndex, listReports, getReport } from '../reports-manifest';
// Daily briefs
import { loadDbIndex, getDbBrief, filterBriefs } from '../daily-briefs-manifest';
// AI threats
import { loadAiThreatsIndex, getAiThreat, filterThreats } from '../ai-threats-manifest';
import { loadRansomwareGroupsIndex, getRansomwareGroup, filterRansomwareGroups } from '../ransomware-groups-manifest';
import {
  loadEscapeIndex,
  getEscapeIncident,
  filterEscapes,
  escapeTimelineBuckets,
  loadEscapeGuardrails,
  loadEscapeTrackers,
} from '../ai-escape-manifest';
// Webamon DTB
import { loadWdtbIndex, getWdtbBrief, getWdtbLatest, filterWdtbBriefs } from '../webamon-dtb-manifest';
// PCMedicalist
import { loadPcmIndex, getPcmDigest, getPcmLatest, filterPcmDigests } from '../pcmedicalist-manifest';
// OSS feeds
import { loadOssFeedsIndex, getOssFeedsByCategory, filterFeeds } from '../oss-feeds-manifest';
// OpenSanctions
import { opensanctionsSearch, opensanctionsEntity, opensanctionsStats } from '../opensanctions';
import { opencveGetCve } from '../opencve';
// OSINT manifest
import { loadOsintIndex, listPortals, getPortal } from '../osint-manifest';
// CTI bookmarks (Chick3nHawk01 collection, live/reference/missing tagged)
import { loadCtiBookmarksIndex, listBookmarks, getBookmark } from '../cti-bookmarks-manifest';
// LOTS + MalAPI (mr.d0x catalogs)
import { loadLotsIndex, listLots, getLots } from '../lots-manifest';
import { loadMalapiIndex, listMalapi, getMalapi } from '../malapi-manifest';
// MITRE CAR + CAPEC
import { loadCarIndex, listCar, getCar } from '../car-manifest';
import { loadCapecIndex, listCapec, getCapec } from '../capec-manifest';
// HijackLibs (DLL sideloading catalog)
import { loadHijacklibsIndex, listHijacklibs, getHijacklib } from '../hijacklibs-manifest';
// VERIS taxonomy + MITRE Engage
import { loadVerisIndex, listVeris, getVeris } from '../veris-manifest';
import { loadEngageIndex, listEngage, getEngage } from '../engage-manifest';
// Tools manifest
import { loadToolsIndex, getTool, listTools } from '../tools-manifest';
// Tor / darknet
import { torStatus, torFetchOnion, torScrapeOnion, torSearchOnion, torExitNodes, torExitCheck } from '../darknet';
// depx (supply-chain malicious packages) — uses REST route, not a lib
// breach_vip_search — uses REST route

// PromptIntel IoPC taxonomy (mirror-backed)
import {
  loadPromptIntelIndex,
  filterPromptIntelEntries,
  getPromptIntelEntry,
  translateAcrossFrameworks,
} from '../promptintel-manifest';
type EnvWithAssets = {
  ASSETS?: Fetcher;
  TRACEIX_API_KEY?: string;
  WHOXY_API_KEY?: string;
  TRUECALLER_API_KEY?: string;
  INTELX_API_KEY?: string;
  OPENCVE_API_TOKEN?: string;
};

/**
 * Build AgentTool[] entries for MCP-only tools, calling library
 * functions directly (same as the MCP server). Deduplicates against
 * the existing registry so we never register the same tool twice.
 */
export function bridgeMcpTools(
  assets: Fetcher | undefined,
  env: EnvWithAssets,
  existingNames: Set<string>,
  self?: Fetcher,
  internalHeader?: Record<string, string>
): AgentTool[] {
  const tools: AgentTool[] = [];
  const seen = new Set(existingNames);

  function add(tool: AgentTool): void {
    if (seen.has(tool.name)) return;
    seen.add(tool.name);
    tools.push(tool);
  }

  // Helper: call a REST route via self.fetch (for tools that don't have
  // a direct library function, like depx and breach_vip_search).
  async function apiFetch<T>(path: string): Promise<T> {
    if (!self) throw new Error('self fetcher unavailable for MCP bridge REST call');
    const headers: Record<string, string> = { accept: 'application/json', ...(internalHeader ?? {}) };
    const req = new Request(`https://api.local${path}`, { headers, signal: AbortSignal.timeout(30_000) });
    const res = await self.fetch(req);
    if (!res.ok) {
      const body = await res.text().catch(() => '');
      throw new Error(`API ${res.status}: ${body.slice(0, 200)}`);
    }
    return (await res.json()) as T;
  }

  // Helper: call a REST route with a non-GET method (POST/PUT/DELETE).
  async function apiFetchWithMethod<T>(path: string, method: string, body?: unknown): Promise<T> {
    if (!self) throw new Error('self fetcher unavailable for MCP bridge REST call');
    const headers: Record<string, string> = { accept: 'application/json', ...(internalHeader ?? {}) };
    const init: RequestInit = { method, headers, signal: AbortSignal.timeout(30_000) };
    if (body !== undefined) {
      headers['content-type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const req = new Request(`https://api.local${path}`, init);
    const res = await self.fetch(req);
    if (!res.ok) {
      const text = await res.text().catch(() => '');
      throw new Error(`API ${res.status}: ${text.slice(0, 200)}`);
    }
    return (await res.json()) as T;
  }

  // ══════════════════════════════════════════════════════════════════════
  //  THREAT INTEL — ti_* (CVEs, KEV, IOCs, sector briefs, detection lists)
  // ══════════════════════════════════════════════════════════════════════

  // ══════════════════════════════════════════════════════════════════════
  //  PROMPTINTEL — pi_* (IoPC taxonomy; mirror-backed, no key, no quota)
  // ══════════════════════════════════════════════════════════════════════
  //
  // Only the mirror-backed tools are bridged. The live ones (prompt reads,
  // indicator checks, scans, hash lookups) spend the PromptIntel account's
  // daily allowance and stay MCP-only so an agent loop cannot burn it.

  add({
    name: 'pi_taxonomy',
    description:
      'List IoPC (Indicators of Prompt Compromise) techniques from the local PromptIntel mirror: 9 domains, 35 techniques, each mapped to OWASP LLM, OWASP Agentic, MITRE ATLAS, Google SAIF, CSA AARM and NIST AI RMF. Use it to classify an AI-agent attack or to find the technique behind a control. No API key or quota needed.',
    params: [
      {
        name: 'domain',
        type: 'string',
        description: 'Domain code, e.g. T1 (Instruction & Input Injection)',
        required: false,
      },
      {
        name: 'framework',
        type: 'string',
        description: 'Only techniques mapped to this framework, e.g. MITRE ATLAS',
        required: false,
      },
      { name: 'maturity', type: 'string', description: 'active, experimental or deprecated', required: false },
      {
        name: 'q',
        type: 'string',
        description: 'Free-text search over id, name, summary and framework names',
        required: false,
      },
      { name: 'limit', type: 'number', description: 'Max techniques (default 100, max 200)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadPromptIntelIndex(assets);
      return filterPromptIntelEntries(idx.entries, {
        domain: args.domain as string | undefined,
        framework: args.framework as string | undefined,
        maturity: args.maturity as string | undefined,
        keyword: args.q as string | undefined,
        limit: (args.limit as number) ?? 100,
      });
    },
  });

  add({
    name: 'pi_get_entry',
    description:
      'Return one IoPC entry (technique IOPC-T1.001 or registry IOPC-R012) with its description, maturity/evidence status and every framework mapping row. Mirror-backed — no key or quota needed.',
    params: [{ name: 'id', type: 'string', description: 'IoPC entry id, e.g. "IOPC-T1.001"', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getPromptIntelEntry(assets, args.id as string);
    },
  });

  add({
    name: 'pi_translate',
    description:
      'Translate an AI-security framework item into the other frameworks (e.g. OWASP_LLM LLM01 → MITRE ATLAS AML.T0051). The link is derived through the IoPC techniques both items map to, and `via` names them. Mirror-backed — no key or quota needed.',
    params: [
      {
        name: 'framework',
        type: 'string',
        description: 'Source framework, e.g. OWASP_LLM, MITRE_ATLAS',
        required: true,
      },
      { name: 'ref', type: 'string', description: 'Item id in that framework, e.g. LLM01', required: true },
      { name: 'to', type: 'string', description: 'Only return this target framework', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadPromptIntelIndex(assets);
      return translateAcrossFrameworks(
        idx,
        args.framework as string,
        args.ref as string,
        args.to as string | undefined
      );
    },
  });

  add({
    name: 'ti_list_cves',
    description:
      'List CVEs from the threat-intel vertical (NVD + CISA KEV). CVEs are enriched with priority scoring (CVSS + KEV + recency). Filter by severity, KEV-only, vendor, recency, or keyword.',
    params: [
      {
        name: 'severity',
        type: 'enum',
        description: 'Filter by CVSS v3 severity: critical, high, medium, low, unknown',
        required: false,
        enum: ['critical', 'high', 'medium', 'low', 'unknown'],
      },
      {
        name: 'kevOnly',
        type: 'boolean',
        description: 'Only return CVEs in CISA Known Exploited Vulnerabilities catalog',
        required: false,
      },
      {
        name: 'vendor',
        type: 'string',
        description: 'Case-insensitive substring match against vendor field',
        required: false,
      },
      {
        name: 'daysBack',
        type: 'number',
        description: 'Only CVEs published within this many days (1-365)',
        required: false,
      },
      { name: 'minPriority', type: 'number', description: 'Minimum priority score (0-100)', required: false },
      {
        name: 'keyword',
        type: 'string',
        description: 'Case-insensitive match against CVE ID / vendor / product / description',
        required: false,
      },
      { name: 'limit', type: 'number', description: 'Max CVEs to return (default 50, max 200)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadTiIndex(assets);
      return filterCves(idx, {
        severity: args.severity as TiSeverity | undefined,
        kevOnly: args.kevOnly as boolean | undefined,
        vendor: args.vendor as string | undefined,
        daysBack: args.daysBack as number | undefined,
        minPriority: args.minPriority as number | undefined,
        keyword: args.keyword as string | undefined,
        limit: (args.limit as number) ?? 50,
      });
    },
  });

  add({
    name: 'ti_get_cve',
    description:
      'Return the full CVE body with CVSS vector, CWE IDs, references, and LLM summary/recommended action. Use ti_list_cves first to discover CVE IDs.',
    params: [
      { name: 'cveId', type: 'string', description: 'CVE ID, e.g. "CVE-2026-1001". Case-insensitive.', required: true },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getTiCve(assets, args.cveId as string);
    },
  });

  add({
    name: 'ti_list_kev',
    description:
      'Return the CISA Known Exploited Vulnerabilities (KEV) snapshot — actively exploited CVEs with required actions and due dates.',
    params: [
      { name: 'vendor', type: 'string', description: 'Filter by vendor (case-insensitive substring)', required: false },
      { name: 'limit', type: 'number', description: 'Max KEV entries (default 100, max 500)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const kev = await loadKevSnapshot(assets);
      const needle = (args.vendor as string)?.toLowerCase();
      const out = needle ? kev.filter((e) => e.vendor.toLowerCase().includes(needle)) : kev;
      return out.slice(0, (args.limit as number) ?? 100);
    },
  });

  add({
    name: 'ti_list_iocs',
    description: 'List IOC families (ransomware, malware, APT, C2, phishing, stealers) from the threat-intel vertical.',
    params: [
      {
        name: 'category',
        type: 'enum',
        description: 'Filter by category',
        required: false,
        enum: ['ransomware', 'malware', 'apt', 'c2', 'phishing', 'stealer', 'other'],
      },
      {
        name: 'keyword',
        type: 'string',
        description: 'Substring match against slug / family / aliases / description',
        required: false,
      },
      { name: 'limit', type: 'number', description: 'Max families (default 50, max 100)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadTiIndex(assets);
      return filterIocs(idx, {
        category: args.category as TiIocIndexEntry['category'] | undefined,
        keyword: args.keyword as string | undefined,
        limit: (args.limit as number) ?? 50,
      });
    },
  });

  add({
    name: 'ti_get_ioc',
    description:
      'Return the full IOC family body with indicators, MITRE techniques, and context. Use ti_list_iocs first to discover family slugs.',
    params: [
      { name: 'slug', type: 'string', description: 'IOC family slug, e.g. "lockbit-4-0-ransomware"', required: true },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getTiIoc(assets, args.slug as string);
    },
  });

  add({
    name: 'ti_brief_sector',
    description:
      'Return a sector-specific threat brief (Financial, Healthcare, or Government) with executive summary, top threats, and recommended actions.',
    params: [
      {
        name: 'sector',
        type: 'enum',
        description: 'Target sector',
        required: true,
        enum: ['financial', 'healthcare', 'government'],
      },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getTiSector(assets, args.sector as string);
    },
  });

  add({
    name: 'ti_list_detection_lists',
    description:
      'List SOC/DFIR detection lists (suspicious named pipes, ports, user-agents, mutexes, ransomware extensions) sourced from mthcht/awesome-lists.',
    params: [
      {
        name: 'category',
        type: 'string',
        description: 'Filter by category: windows, network, ransomware, hardware, cloud, general',
        required: false,
      },
      {
        name: 'keyword',
        type: 'string',
        description: 'Substring match against slug / title / description',
        required: false,
      },
      { name: 'limit', type: 'number', description: 'Max lists (default 50, max 100)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadTiIndex(assets);
      return filterLists(idx, {
        category: args.category as string | undefined,
        keyword: args.keyword as string | undefined,
        limit: (args.limit as number) ?? 50,
      });
    },
  });

  add({
    name: 'ti_get_detection_list',
    description:
      'Return a detection list with all entries. Filter by keyword or severity. Use ti_list_detection_lists first to discover slugs.',
    params: [
      { name: 'slug', type: 'string', description: 'List slug, e.g. "suspicious-named-pipes"', required: true },
      { name: 'keyword', type: 'string', description: 'Filter entries by keyword', required: false },
      { name: 'severity', type: 'string', description: 'Filter entries by severity', required: false },
      { name: 'limit', type: 'number', description: 'Max entries (default 500, max 2000)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const body = await getTiList(assets, args.slug as string);
      if (!body) return null;
      return searchListEntries(body, {
        keyword: args.keyword as string | undefined,
        severity: args.severity as string | undefined,
        limit: (args.limit as number) ?? 500,
      });
    },
  });

  add({
    name: 'ti_stats',
    description:
      'Return cache + manifest stats for the Threat Intel data: index loaded, KEV loaded, body-cache sizes and hit ratios.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadTiIndex(assets);
      return { counts: idx.counts, source: idx.source, lastSyncedAt: idx.lastSyncedAt, cache: tiCacheStats() };
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  DARKNET DIRECTORY — ti_*darknet* (darknetlist.is)
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'ti_list_darknet',
    description:
      'List Tor-accessible sites from the darknetlist.is directory (markets, forums, news, security, comms, crypto, tools, AI). Each site has live up/down status, onion URL, response code, and fingerprint. Filter by category, status, recommended, or keyword.',
    params: [
      {
        name: 'category',
        type: 'string',
        description: 'Filter by category: markets, search, forums, news, security, communications, crypto, tools, ai',
        required: false,
      },
      { name: 'status', type: 'enum', description: 'Filter by live status', required: false, enum: ['up', 'down'] },
      { name: 'recommended', type: 'boolean', description: 'Only return recommended sites', required: false },
      { name: 'onionOnly', type: 'boolean', description: 'Only return .onion sites', required: false },
      {
        name: 'keyword',
        type: 'string',
        description: 'Substring match against site name / DWD ID / category',
        required: false,
      },
      { name: 'limit', type: 'number', description: 'Max sites (default 200, max 500)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadDarknetIndex(assets);
      return filterDarknetSites(idx, {
        category: args.category as string | undefined,
        status: args.status as 'up' | 'down' | undefined,
        recommendedOnly: args.recommended as boolean | undefined,
        onionOnly: args.onionOnly as boolean | undefined,
        keyword: args.keyword as string | undefined,
        limit: (args.limit as number) ?? 200,
      });
    },
  });

  add({
    name: 'ti_get_darknet_site',
    description:
      'Return the full site body from the darknetlist.is directory: name, DWD ID, category, onion URL, live status, mirror counts, latency, HTTP code, page size, and fingerprint.',
    params: [
      {
        name: 'slug',
        type: 'string',
        description: 'Site slug (DWD ID lowercased, e.g. "dwd-3c9c-715")',
        required: true,
      },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getDarknetSite(assets, args.slug as string);
    },
  });

  add({
    name: 'ti_get_darknet_category',
    description:
      'Return all sites in a darknetlist.is category (markets, search, forums, news, security, communications, crypto, tools, ai) with full details.',
    params: [
      {
        name: 'category',
        type: 'string',
        description: 'Category ID: markets, search, forums, news, security, communications, crypto, tools, ai',
        required: true,
      },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getDarknetCategory(assets, args.category as string);
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  THREATCLUSTER FEEDS — tc_* (threatcluster.io)
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'tc_feed',
    description:
      'List ThreatCluster (threatcluster.io) public feed summaries: trending threat clusters, CVE vulnerabilities, exploits with public PoCs, dark-web victims, and the IOC blocklist — with per-feed counts and last build dates.',
    params: [
      {
        name: 'feed',
        type: 'enum',
        description: 'Which feed to inspect',
        required: false,
        enum: ['clusters', 'vulnerabilities', 'exploits', 'victims', 'iocs', 'misp'],
      },
      {
        name: 'keyword',
        type: 'string',
        description: 'Substring match against titles / CVE IDs / victim names / IOC values',
        required: false,
      },
      { name: 'limit', type: 'number', description: 'Max items (default 50, max 500)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadThreatClusterIndex(assets);
      const kind = (args.feed as string) ?? 'clusters';
      const keyword = args.keyword as string | undefined;
      const limit = (args.limit as number) ?? 50;
      if (kind === 'vulnerabilities') return filterTcVulns(idx, { keyword, limit });
      if (kind === 'exploits') return filterTcExploits(idx, { keyword, limit });
      if (kind === 'victims') return filterTcVictims(idx, { keyword, limit });
      if (kind === 'iocs') {
        const body = await loadTcIocs(assets);
        return body ? filterTcIocs(body.iocs, { keyword, limit }) : [];
      }
      if (kind === 'misp') {
        const body = await loadTcMispEvents(assets);
        return body ? body.events.slice(0, limit) : [];
      }
      return filterTcClusters(idx, { keyword, limit });
    },
  });

  add({
    name: 'tc_get_cluster',
    description:
      'Return the full ThreatCluster trending-cluster body: title, publication date, source count, link to the cluster page, and full description with key points.',
    params: [
      {
        name: 'slug',
        type: 'string',
        description: 'Cluster slug (last segment of the cluster URL)',
        required: true,
      },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getTcCluster(assets, args.slug as string);
    },
  });

  add({
    name: 'tc_get_cve',
    description:
      'Return a single ThreatCluster CVE item from the vulnerabilities feed (7-day window) or the exploits feed (30-day window, public PoCs).',
    params: [
      { name: 'cveId', type: 'string', description: 'CVE ID, e.g. "CVE-2026-63030"', required: true },
      {
        name: 'feed',
        type: 'enum',
        description: 'Which feed to read from',
        required: false,
        enum: ['vulnerabilities', 'exploits'],
      },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const id = (args.cveId as string).toUpperCase();
      if (args.feed === 'exploits') return getTcExploit(assets, id);
      return (await getTcVuln(assets, id)) ?? getTcExploit(assets, id);
    },
  });

  add({
    name: 'tc_list_victims',
    description:
      'List newly observed ransomware leak-site victims from the ThreatCluster Dark Web Victims feed (14-day window). Filter by group, sector, country, or keyword.',
    params: [
      { name: 'group', type: 'string', description: 'Filter by ransomware group name', required: false },
      { name: 'sector', type: 'string', description: 'Filter by victim sector', required: false },
      { name: 'country', type: 'string', description: 'Filter by victim country code', required: false },
      {
        name: 'keyword',
        type: 'string',
        description: 'Substring match against victim / group / sector / country',
        required: false,
      },
      { name: 'limit', type: 'number', description: 'Max victims (default 100, max 500)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadThreatClusterIndex(assets);
      return filterTcVictims(idx, {
        group: args.group as string | undefined,
        sector: args.sector as string | undefined,
        country: args.country as string | undefined,
        keyword: args.keyword as string | undefined,
        limit: (args.limit as number) ?? 100,
      });
    },
  });

  add({
    name: 'tc_list_iocs',
    description:
      'List high-confidence malicious domains and IPs from the ThreatCluster IOC blocklist (last 30 days), each with reason, first/last seen, and source articles.',
    params: [
      { name: 'type', type: 'enum', description: 'Indicator type', required: false, enum: ['domain', 'ipv4', 'ipv6'] },
      {
        name: 'keyword',
        type: 'string',
        description: 'Substring match against value / reason / source',
        required: false,
      },
      { name: 'limit', type: 'number', description: 'Max IOCs (default 200, max 1000)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const body = await loadTcIocs(assets);
      if (!body) return [];
      return filterTcIocs(body.iocs, {
        type: args.type as string | undefined,
        keyword: args.keyword as string | undefined,
        limit: (args.limit as number) ?? 200,
      });
    },
  });

  add({
    name: 'tc_list_entities',
    description:
      'List ThreatCluster-derived entity profiles: threat actors (MISP galaxy attribution), ransomware groups and sectors (dark-web victims), malware families (Daily-Hunt dictionary matching), and CVEs (feed + cluster-text extraction). Filter by type, keyword, or minimum mention count. Deterministic build-time extraction — no LLM in the loop.',
    params: [
      {
        name: 'type',
        type: 'enum',
        description: 'Restrict to one entity type',
        required: false,
        enum: ['actor', 'group', 'malware', 'cve', 'sector'],
      },
      {
        name: 'keyword',
        type: 'string',
        description: 'Substring match against name or aliases',
        required: false,
      },
      {
        name: 'minMentions',
        type: 'number',
        description: 'Only entities mentioned at least this many times',
        required: false,
      },
      { name: 'limit', type: 'number', description: 'Max entities (default 100, max 500)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadTcEntities(assets);
      return {
        counts: idx.counts,
        entities: filterTcEntities(idx, {
          type: args.type as TcEntityType | undefined,
          keyword: args.keyword as string | undefined,
          minMentions: args.minMentions as number | undefined,
          limit: (args.limit as number) ?? 100,
        }),
      };
    },
  });

  add({
    name: 'tc_get_entity',
    description:
      'Return the full ThreatCluster entity profile: threat summary, mention frequency by day, recent activity (clusters / victims / CVEs / MISP events), and a weighted related-entity graph from record-level co-occurrence (e.g. a ransomware group links to the sectors it hit, an actor links to the malware and CVEs co-mentioned with it).',
    params: [
      {
        name: 'type',
        type: 'enum',
        description: 'Entity type',
        required: true,
        enum: ['actor', 'group', 'malware', 'cve', 'sector'],
      },
      {
        name: 'slug',
        type: 'string',
        description: 'Entity slug, e.g. "lazarus-group", "clop", "CVE-2024-27253"',
        required: true,
      },
      {
        name: 'activityLimit',
        type: 'number',
        description: 'Max recent-activity items (default 12)',
        required: false,
      },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const body = await getTcEntity(assets, args.type as TcEntityType, args.slug as string);
      if (!body) return null;
      const activityLimit = (args.activityLimit as number | undefined) ?? 12;
      body.recentActivity = body.recentActivity.slice(0, activityLimit);
      return body;
    },
  });

  add({
    name: 'ti_list_threaticon_actors',
    description:
      'List threat-actor profiles from the Threaticon catalog: name, MITRE ATT&CK ID, status, TLP, confidence, types, origin country, per-actor technique/tool/geo counts. Filter by type, country, TLP, status, MITRE presence, or keyword.',
    params: [
      { name: 'type', type: 'string', description: 'Substring filter on actor types', required: false },
      {
        name: 'country',
        type: 'string',
        description: 'Two-letter origin country code, e.g. "ru", "cn", "kp"',
        required: false,
      },
      { name: 'tlp', type: 'string', description: 'TLP level (white/green/amber/red)', required: false },
      { name: 'status', type: 'string', description: 'Activity status', required: false },
      { name: 'hasMitre', type: 'boolean', description: 'Only actors with a MITRE group ID', required: false },
      {
        name: 'keyword',
        type: 'string',
        description: 'Substring match against name, MITRE ID, types, origin',
        required: false,
      },
      { name: 'limit', type: 'number', description: 'Max actors (default 100, max 1000)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadThreaticonIndex(assets);
      return {
        source: idx.source,
        syncedAt: idx.syncedAt,
        total: idx.counts.actors,
        actors: filterThreaticonActors(idx, {
          type: args.type as string | undefined,
          country: args.country as string | undefined,
          tlp: args.tlp as string | undefined,
          status: args.status as string | undefined,
          hasMitre: args.hasMitre as boolean | undefined,
          keyword: args.keyword as string | undefined,
          limit: (args.limit as number) ?? 100,
        }),
      };
    },
  });

  add({
    name: 'ti_get_threaticon_actor',
    description:
      'Return the full Threaticon actor profile: executive summary, key capabilities, goals & targeting, MITRE ATT&CK tactics and techniques, software/tooling, IOC patterns, recommended actions, campaigns & victims, targeted sectors and countries, aliases, confidence.',
    params: [
      {
        name: 'slug',
        type: 'string',
        description: 'Actor slug, e.g. "lazarus-group", "apt41"',
        required: true,
      },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getThreaticonActor(assets, args.slug as string);
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  DPHISH PHISHING FEED — ti_*dphish* (dphish.com, TAXII 2.1)
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'ti_list_dphish',
    description:
      'List phishing indicators from the dPhish public TAXII 2.1 collection (dphish.com): malicious domains, phishing URLs, sender IPs, phone numbers, and attachment rules — with active/revoked status, category, confidence, score, and validity window.',
    params: [
      {
        name: 'category',
        type: 'string',
        description: 'Filter by category: domain, ipv4, ipv6, url, phone, file, email, other',
        required: false,
      },
      {
        name: 'activeOnly',
        type: 'boolean',
        description: 'Only indicators live right now (not revoked, within validity window)',
        required: false,
      },
      { name: 'keyword', type: 'string', description: 'Substring match against value / description', required: false },
      { name: 'limit', type: 'number', description: 'Max indicators (default 100, max 1000)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadDphishIndex(assets);
      const indicators = filterDphishIndicators(idx, {
        category: args.category as string | undefined,
        activeOnly: args.activeOnly as boolean | undefined,
        keyword: args.keyword as string | undefined,
        limit: (args.limit as number) ?? 100,
      });
      return {
        source: idx.source,
        sourceUrl: idx.sourceUrl,
        syncedAt: idx.syncedAt,
        counts: idx.counts,
        returned: indicators.length,
        indicators,
      };
    },
  });

  add({
    name: 'ti_get_dphish_indicator',
    description:
      'Return the full dPhish indicator body for one slug: STIX id, observable value, category, pattern (STIX or YARA), description, dates, validity window, revoked status, confidence, score, labels, indicator types.',
    params: [
      {
        name: 'slug',
        type: 'string',
        description: 'Indicator slug (lowercased, e.g. "185.225.19.240-59c41c") from ti_list_dphish',
        required: true,
      },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getDphishIndicator(assets, args.slug as string);
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  LIVING THREAT REPOSITORY — ti_*living_threat* (living-threat.rabitanoor.com)
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'ti_list_living_threat',
    description:
      'List incidents from the Living Threat Repository: real-world incidents mapped to MITRE ATT&CK tactic/technique chains, with severity, priority score, CVE/actor/tool counts. Filter by tactic, technique ID, severity, actor, keyword, or minimum priority.',
    params: [
      { name: 'tactic', type: 'string', description: 'ATT&CK tactic name (e.g. "Initial Access")', required: false },
      { name: 'technique', type: 'string', description: 'ATT&CK technique ID (e.g. "T1190")', required: false },
      { name: 'severity', type: 'string', description: 'Critical | High | Moderate | Low', required: false },
      { name: 'actor', type: 'string', description: 'Threat-actor name (substring)', required: false },
      {
        name: 'keyword',
        type: 'string',
        description: 'Substring match against title / source / actors / techniques',
        required: false,
      },
      { name: 'minPriority', type: 'number', description: 'Minimum priority score (0-100)', required: false },
      { name: 'limit', type: 'number', description: 'Max incidents (default 100, max 1000)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadLivingThreatIndex(assets);
      const incidents = filterLivingThreatIncidents(idx, {
        tactic: args.tactic as string | undefined,
        technique: args.technique as string | undefined,
        severity: args.severity as string | undefined,
        actor: args.actor as string | undefined,
        keyword: args.keyword as string | undefined,
        minPriority: args.minPriority as number | undefined,
        limit: (args.limit as number) ?? 100,
      });
      return {
        source: idx.source,
        sourceUrl: idx.sourceUrl,
        repoUrl: idx.repoUrl,
        syncedAt: idx.syncedAt,
        meta: idx.meta,
        counts: idx.counts,
        returned: incidents.length,
        incidents,
      };
    },
  });

  add({
    name: 'ti_get_living_threat_incident',
    description:
      'Return the full Living Threat Repository incident for one slug: per-kill-chain-stage analyses with ATT&CK tactic/technique mappings, per-stage detection + remediation notes, CVEs, actors, tools, detection rules, diamond-model + kill-chain summaries, priority scores, and post-incident recommendations.',
    params: [
      {
        name: 'slug',
        type: 'string',
        description: 'Incident slug (title + sequence) from ti_list_living_threat',
        required: true,
      },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getLivingThreatIncident(assets, args.slug as string);
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  MALWAREANALYZER BY CYBLE — ti_*malwareanalyzer* (malwareanalyzer.com)
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'ti_list_malwareanalyzer',
    description:
      'List URL entries from the MalwareAnalyzer by Cyble public feeds (malwareanalyzer.com): verdict=malicious URLs or newly-observed scans, with url, hostname, apex, verdict, score, brands, categories, time. Filter by feed, verdict, category, or keyword.',
    params: [
      {
        name: 'feed',
        type: 'string',
        description: 'Feed name: malicious (default) or newly-observed',
        required: false,
      },
      {
        name: 'verdict',
        type: 'string',
        description: 'Filter by verdict (malicious | unknown | suspicious)',
        required: false,
      },
      {
        name: 'category',
        type: 'string',
        description: 'Filter by category (e.g. "suspicious-infrastructure")',
        required: false,
      },
      {
        name: 'keyword',
        type: 'string',
        description: 'Substring match against url / hostname / apex',
        required: false,
      },
      { name: 'limit', type: 'number', description: 'Max entries (default 200, max 200)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadMaIndex(assets);
      const name = (args.feed as string | undefined) === 'newly-observed' ? 'newly-observed' : 'malicious';
      const entries = await getMaFeed(assets, name);
      const out = filterMaFeed(entries, {
        verdict: args.verdict as string | undefined,
        category: args.category as string | undefined,
        keyword: args.keyword as string | undefined,
        limit: (args.limit as number) ?? 200,
      });
      return {
        source: idx.source,
        sourceUrl: idx.sourceUrl,
        syncedAt: idx.syncedAt,
        feed: name,
        counts: idx.counts,
        returned: out.length,
        entries: out,
      };
    },
  });

  add({
    name: 'ti_malwareanalyzer_lookup',
    description:
      'Live reputation lookup for one IOC (IP / domain / URL / hash) against MalwareAnalyzer by Cyble (keyless): verdict, 0-100 score, first/last seen, prevalence, tags. Use to enrich an indicator during an investigation.',
    params: [
      {
        name: 'indicator',
        type: 'string',
        description: 'IOC value (IP / domain / URL / hash), no spaces',
        required: true,
      },
    ],
    execute: async (args) => {
      return malwareAnalyzerLookup(args.indicator as string);
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  SECURITY INVESTIGATOR — si_* (25 skills, 45 KQL queries, 3 automations)
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'si_list_skills',
    description:
      'List the 25 Security Investigator Agent Skills (Microsoft Sentinel / Defender XDR), filter by category or keyword. Each skill is a markdown playbook for a specific investigation type.',
    params: [
      { name: 'category', type: 'string', description: 'Filter by skill category', required: false },
      { name: 'keyword', type: 'string', description: 'Substring match against title / description', required: false },
      { name: 'limit', type: 'number', description: 'Max skills (default 50)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadSiIndex(assets);
      return filterSkills(idx, {
        category: args.category as SiSkillCategory | undefined,
        keyword: args.keyword as string | undefined,
        limit: (args.limit as number) ?? 50,
      });
    },
  });

  add({
    name: 'si_get_skill',
    description:
      'Return the full SKILL.md body (markdown) for a Security Investigator skill slug. Use si_list_skills first to discover slugs.',
    params: [{ name: 'slug', type: 'string', description: 'Skill slug, e.g. "svg-dashboard"', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getSiSkill(assets, args.slug as string);
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  CTI INVESTIGATION SKILLS — cti_* (custom methodology playbooks)
  //  Markdown playbooks that guide the investigator's methodology per query
  //  type (IOC pivot, ransomware deep-dive, CVE triage, APT profiling, domain
  //  infrastructure, malware sample analysis). The agent lists/retrieves these
  //  to pick the right investigation methodology before running tools.
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'cti_list_skills',
    description:
      'List the custom CTI investigation methodology skills (IOC pivot, ransomware deep-dive, CVE triage, APT profiling, domain infrastructure, malware sample analysis). Each skill is a markdown playbook guiding which tools to call and which report sections to populate. Filter by category or keyword.',
    params: [
      { name: 'category', type: 'string', description: 'Filter by skill category', required: false },
      {
        name: 'keyword',
        type: 'string',
        description: 'Substring match against title / description / trigger keywords',
        required: false,
      },
      { name: 'limit', type: 'number', description: 'Max skills (default 50)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadCtiIndex(assets);
      return filterCtiSkills(idx, {
        category: args.category as string | undefined,
        keyword: args.keyword as string | undefined,
        limit: (args.limit as number) ?? 50,
      });
    },
  });

  add({
    name: 'cti_get_skill',
    description:
      'Return the full methodology playbook (markdown) for a CTI investigation skill slug. Use cti_list_skills first to discover slugs. The playbook tells you which tools to call, which report sections to populate, and which anti-patterns to avoid for the investigation type.',
    params: [
      { name: 'slug', type: 'string', description: 'Skill slug, e.g. "ioc-pivot-investigation"', required: true },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getCtiSkill(assets, args.slug as string);
    },
  });

  add({
    name: 'cti_pick_skill_for_query',
    description:
      'Pick the best-matching CTI investigation skill for a query (by trigger keyword match). Returns the skill slug + name so you can retrieve the full playbook with cti_get_skill. Call this at the start of an investigation to load the right methodology.',
    params: [
      { name: 'query', type: 'string', description: 'The investigation query text', required: true },
      {
        name: 'queryType',
        type: 'string',
        description: 'The query type (actor, ioc, cve, ransomware, etc.)',
        required: false,
      },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadCtiIndex(assets);
      const skill = pickCtiSkillForQuery(idx, args.query as string, (args.queryType as string) ?? '');
      return skill ?? { slug: null, message: 'No matching skill — use cti_list_skills to browse all methodologies.' };
    },
  });

  add({
    name: 'si_list_queries',
    description: 'List the 45 KQL queries (Sentinel / Defender XDR Advanced Hunting), filter by domain or keyword.',
    params: [
      { name: 'domain', type: 'string', description: 'Filter by KQL domain', required: false },
      { name: 'keyword', type: 'string', description: 'Substring match against title / description', required: false },
      { name: 'limit', type: 'number', description: 'Max queries (default 50)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadSiIndex(assets);
      return filterQueries(idx, {
        keyword: args.keyword as string | undefined,
        limit: (args.limit as number) ?? 50,
      });
    },
  });

  add({
    name: 'si_get_query',
    description: 'Return the full KQL query body (markdown) for a slug. Use si_list_queries first to discover slugs.',
    params: [{ name: 'slug', type: 'string', description: 'Query slug', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getSiQuery(assets, args.slug as string);
    },
  });

  add({
    name: 'si_get_automation',
    description: 'Return a Security Investigator scheduled-workflow definition (3 available).',
    params: [{ name: 'slug', type: 'string', description: 'Automation slug', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getSiAutomation(assets, args.slug as string);
    },
  });

  add({
    name: 'si_list_docs',
    description:
      'List the Security Investigator knowledge-base docs (Sentinel guides, KQL cookbooks, identity protection, honeypot, ingestion cost).',
    params: [{ name: 'keyword', type: 'string', description: 'Substring match', required: false }],
    execute: async (_args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadDocsIndex(assets);
      return idx;
    },
  });

  add({
    name: 'si_get_doc',
    description:
      'Return a Security Investigator knowledge-base doc body (markdown). Use si_list_docs first to discover slugs.',
    params: [{ name: 'slug', type: 'string', description: 'Doc slug', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getDoc(assets, args.slug as string);
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  WINREG — Windows Registry Forensic Artifacts (292 artifacts)
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'winreg_list_artifacts',
    description:
      'List Windows Registry forensic artifacts (292 total, 16 categories, 10 hive types, 77 MITRE techniques). Filter by category, hive, or keyword.',
    params: [
      { name: 'category', type: 'string', description: 'Filter by category', required: false },
      {
        name: 'keyword',
        type: 'string',
        description: 'Substring match against name / description / path',
        required: false,
      },
      { name: 'limit', type: 'number', description: 'Max artifacts (default 100, max 500)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadWinRegIndex(assets);
      return filterArtifacts(idx, {
        keyword: args.keyword as string | undefined,
        limit: (args.limit as number) ?? 100,
      });
    },
  });

  add({
    name: 'winreg_get_artifact',
    description:
      'Return the full Windows Registry forensic artifact body: registry path, hive, category, MITRE techniques, description, and references. Use winreg_list_artifacts first to discover slugs.',
    params: [{ name: 'slug', type: 'string', description: 'Artifact slug', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getWinRegArtifact(assets, args.slug as string);
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  TRACEIX — SHA-256 AV/Reputation Lookup
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'traceix_lookup',
    description:
      'Look up a SHA-256 file hash against traceix.com for per-engine antivirus/reputation verdicts (Safe/Malicious/Unknown/Failed).',
    params: [{ name: 'hash', type: 'string', description: 'SHA-256 file hash (64 hex chars)', required: true }],
    execute: async (args) => {
      if (!env.TRACEIX_API_KEY) throw new Error('TRACEIX_API_KEY not configured');
      return traceixLookup({ TRACEIX_API_KEY: env.TRACEIX_API_KEY }, args.hash as string);
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  NHI SCANNER — non-human & agent identity risk (nhi_*)
  //  Port of github.com/rpmsft9/nhi-scan (MIT). Deterministic, local, no LLM.
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'nhi_scan',
    description:
      'Scan a non-human & agent identity (NHI) inventory and get a risk report: per-identity Tier 1-4 (critical→baseline) from a transparent floor-tier rules engine, plus OWASP NHI Top 10 findings (NHI1-NHI10) with evidence and least-privilege remediation. Input is the inventory JSON (list of NHI records or {identities:[...]}); only id and name are required per record. Deterministic, local, no LLM.',
    params: [
      {
        name: 'inventory',
        type: 'string',
        description:
          'NHI inventory JSON: an array of NHI records, or an object with an "identities" array. Each record needs only id and name; fields like type, privilege, credential, secret_storage, last_rotated_days, last_used_days, exposure, scopes, autonomous, third_party, human_used, shared_across_env, used_by fall back to safe defaults.',
        required: true,
      },
      {
        name: 'format',
        type: 'enum',
        description: 'Output format: json (default) or markdown report',
        required: false,
        enum: ['json', 'markdown'],
      },
    ],
    execute: async (args) => {
      const raw = JSON.parse(args.inventory as string) as unknown;
      const result = nhiScanFleet(nhiParseFleet(raw));
      if (args.format === 'markdown') {
        return { format: 'markdown', markdown: nhiReportMarkdown(result) };
      }
      return nhiReportJson(result);
    },
  });

  add({
    name: 'nhi_inventory',
    description:
      'Summarize a non-human & agent identity (NHI) inventory: counts by identity type and risk tier, plus orphaned and long-lived-secret tallies. Input is the inventory JSON (list of NHI records or {identities:[...]}); only id and name are required per record. Deterministic, local, no LLM.',
    params: [
      {
        name: 'inventory',
        type: 'string',
        description: 'NHI inventory JSON: an array of NHI records, or an object with an "identities" array',
        required: true,
      },
    ],
    execute: async (args) => {
      const raw = JSON.parse(args.inventory as string) as unknown;
      const result = nhiScanFleet(nhiParseFleet(raw));
      return {
        total_identities: result.total,
        by_type: result.typeCounts,
        tier_counts: result.tierCounts,
        orphaned: result.orphaned,
        long_lived_secrets: result.longLived,
      };
    },
  });

  add({
    name: 'nhi_owasp_catalog',
    description:
      'Return the OWASP Non-Human Identities (NHI) Top 10 — 2025 catalog (NHI1-NHI10), the tiering-rule inventory the NHI scanner enforces (rule id, floor tier, rationale), policy thresholds, and the allowed inventory field values. Use before nhi_scan to understand the checks.',
    params: [],
    execute: async () => nhiCatalog(),
  });

  // ══════════════════════════════════════════════════════════════════════
  //  SOCIAL LIVE READERS — Reddit (Arctic Shift) + Telegram (tg.i-c-a.su)
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'reddit_search',
    description:
      'Keyword-search public Reddit posts (title match, last 7 days) via the keyless Arctic Shift archive. Reddit blocks direct API egress, so this reads the public archive mirror; results carry score + comment counts.',
    params: [
      { name: 'q', type: 'string', description: 'Keywords, e.g. "ransomware payment" or "CVE-2026"', required: true },
      {
        name: 'subreddit',
        type: 'string',
        description: 'Limit to one subreddit, e.g. "cybersecurity"',
        required: false,
      },
      { name: 'limit', type: 'number', description: 'Max posts (default 20, max 50)', required: false },
    ],
    execute: async (args) => {
      const items = await searchRedditLive(String(args.q ?? ''), {
        subreddit: args.subreddit ? String(args.subreddit) : undefined,
        limit: typeof args.limit === 'number' ? args.limit : undefined,
      });
      return { q: String(args.q ?? ''), count: items.length, items };
    },
  });

  add({
    name: 'reddit_subreddit_posts',
    description:
      'Latest posts from one subreddit (last 7 days, stickied/NSFW filtered) via the keyless Arctic Shift archive.',
    params: [
      {
        name: 'subreddit',
        type: 'string',
        description: 'Subreddit name, e.g. "blueteamsec" (r/ prefix optional)',
        required: true,
      },
      { name: 'limit', type: 'number', description: 'Max posts (default 25, max 50)', required: false },
    ],
    execute: async (args) => {
      const items = await fetchSubredditLive(
        String(args.subreddit ?? ''),
        typeof args.limit === 'number' ? args.limit : 25
      );
      return { subreddit: String(args.subreddit ?? ''), count: items.length, items };
    },
  });

  add({
    name: 'tg_channel_posts',
    description:
      'Recent posts from ONE public Telegram channel via the keyless tg.i-c-a.su JSON reader (cached 30 min). Works for preview-dark channels that t.me/s does not expose. Media-only posts are dropped.',
    params: [
      {
        name: 'channel',
        type: 'string',
        description: 'Public channel handle, e.g. "breachdetect" or "cvenotify"',
        required: true,
      },
      { name: 'limit', type: 'number', description: 'Max posts (default 20, max 50)', required: false },
    ],
    execute: async (args) =>
      fetchTelegramChannelIca(String(args.channel ?? ''), typeof args.limit === 'number' ? args.limit : 20),
  });

  // ══════════════════════════════════════════════════════════════════════
  //  WHOXY — Reverse WHOIS Lookup
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'whoxy_reverse_whois',
    description:
      'Reverse WHOIS lookup against whoxy.com — find all domains registered by an email, owner name, company, or keyword (705M+ records).',
    params: [
      { name: 'q', type: 'string', description: 'Search term (email, name, company, or keyword)', required: true },
      {
        name: 'type',
        type: 'enum',
        description: 'Search type',
        required: false,
        enum: ['email', 'name', 'company', 'keyword'],
      },
    ],
    execute: async (args) => {
      if (!env.WHOXY_API_KEY) throw new Error('WHOXY_API_KEY not configured');
      return whoxyReverseWhois(
        { WHOXY_API_KEY: env.WHOXY_API_KEY },
        args.q as string,
        (args.type as 'email' | 'name' | 'company' | 'keyword') ?? 'keyword'
      );
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  TRUECALLER — Reverse Phone Lookup
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'truecaller_lookup',
    description:
      'Reverse phone number lookup via Truecaller — get caller name, carrier, spam score, and location data.',
    params: [{ name: 'phone', type: 'string', description: 'Phone number to look up (any format)', required: true }],
    execute: async (args) => {
      if (!env.TRUECALLER_API_KEY) throw new Error('TRUECALLER_API_KEY not configured');
      const { truecallerLookup } = await import('../truecaller');
      return truecallerLookup({ TRUECALLER_API_KEY: env.TRUECALLER_API_KEY }, args.phone as string);
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  DEPX — Supply-Chain Intelligence (REST-backed)
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'depx_feed',
    description:
      'List recently disclosed malicious packages from the OpenSSF Malicious Packages database. Filter by ecosystem and time window.',
    params: [
      { name: 'since', type: 'string', description: 'Time window: 7d, 14d, 30d (default 7d)', required: false },
      { name: 'ecosystem', type: 'string', description: 'Filter by ecosystem: npm, pypi, gem, etc.', required: false },
      { name: 'limit', type: 'number', description: 'Max packages (default 100, max 500)', required: false },
    ],
    execute: async (args) => {
      const params = new URLSearchParams();
      if (args.since) params.set('since', args.since as string);
      if (args.ecosystem) params.set('ecosystem', args.ecosystem as string);
      if (args.limit) params.set('limit', String(args.limit));
      const qs = params.toString();
      return apiFetch(`/api/v1/depx/feed${qs ? `?${qs}` : ''}`);
    },
  });

  add({
    name: 'depx_check',
    description:
      'Check if a package is known-malicious (OpenSSF Malicious Packages database). Returns clean/malicious/unknown verdict.',
    params: [
      { name: 'ecosystem', type: 'string', description: 'Package ecosystem: npm, pypi, gem, etc.', required: true },
      { name: 'package', type: 'string', description: 'Package name', required: true },
    ],
    execute: async (args) => {
      const params = new URLSearchParams({
        ecosystem: args.ecosystem as string,
        package: args.package as string,
      });
      return apiFetch(`/api/v1/depx/feed/check?${params}`);
    },
  });

  add({
    name: 'depx_stats',
    description:
      'Return ecosystem breakdown and feed statistics for the depx supply-chain intelligence feed (30-day window).',
    params: [],
    execute: async () => apiFetch('/api/v1/depx/feed/stats'),
  });

  // ══════════════════════════════════════════════════════════════════════
  //  AI SECURITY — realtime AI vulns / advisories / research (REST-backed)
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'ai_vulns',
    description:
      'Realtime AI vulnerability tracking (EUVD + NVD + OSV watchlist, KEV overlap, EPSS, AI/agent stack facet). Filter by query, KEV-only, min EPSS, source or stack.',
    params: [
      { name: 'q', type: 'string', description: 'Search CVE/GHSA ids, packages, vendors', required: false },
      { name: 'kev_only', type: 'boolean', description: 'Only KEV-listed vulns', required: false },
      { name: 'min_epss', type: 'number', description: 'Minimum EPSS 0-1', required: false },
      { name: 'source', type: 'string', description: 'Source: euvd, nvd, osv, kev', required: false },
      {
        name: 'stack',
        type: 'string',
        description: 'AI/agent stack facet: mcp, agents, inference, retrieval, mlops, runtime, apps',
        required: false,
      },
      { name: 'limit', type: 'number', description: 'Max entries (default 100)', required: false },
    ],
    execute: async (args) => {
      const params = new URLSearchParams();
      if (args.q) params.set('q', args.q as string);
      if (args.kev_only) params.set('kev_only', 'true');
      if (args.min_epss !== undefined) params.set('min_epss', String(args.min_epss));
      if (args.source) params.set('source', args.source as string);
      if (args.stack) params.set('stack', args.stack as string);
      if (args.limit) params.set('limit', String(args.limit));
      const qs = params.toString();
      return apiFetch(`/api/v1/ai-security/vulns${qs ? `?${qs}` : ''}`);
    },
  });

  add({
    name: 'ai_vuln_get',
    description:
      'Full body for one AI vuln (description, references, packages, KEV dates, EPSS). Call ai_vulns first to discover IDs.',
    params: [{ name: 'id', type: 'string', description: 'Vuln ID, e.g. CVE-2026-42271', required: true }],
    execute: async (args) => apiFetch(`/api/v1/ai-security/vulns/${encodeURIComponent(args.id as string)}`),
  });

  add({
    name: 'ai_advisories',
    description:
      'AI advisory firehose: per-package GHSA advisories, cvelistV5 CVE commits, tool release trains, ExploitDB PoCs.',
    params: [
      { name: 'q', type: 'string', description: 'Search titles, sources, CVE ids', required: false },
      {
        name: 'source',
        type: 'string',
        description: 'Source filter (ghsa, garak, pyrit, owasp-llm-top10, exploitdb, …)',
        required: false,
      },
      { name: 'kind', type: 'string', description: 'Kind: advisory, cve, release, exploit', required: false },
      { name: 'limit', type: 'number', description: 'Max entries (default 100)', required: false },
    ],
    execute: async (args) => {
      const params = new URLSearchParams();
      if (args.q) params.set('q', args.q as string);
      if (args.source) params.set('source', args.source as string);
      if (args.kind) params.set('kind', args.kind as string);
      if (args.limit) params.set('limit', String(args.limit));
      const qs = params.toString();
      return apiFetch(`/api/v1/ai-security/advisories${qs ? `?${qs}` : ''}`);
    },
  });

  add({
    name: 'ai_research',
    description: 'AI security research feed (Hacktron, Unit42, CSA, BleepingComputer AI-filtered).',
    params: [
      { name: 'q', type: 'string', description: 'Search titles and sources', required: false },
      {
        name: 'source',
        type: 'string',
        description: 'Source: hacktron, unit42, csa, bleepingcomputer',
        required: false,
      },
      { name: 'limit', type: 'number', description: 'Max entries (default 100)', required: false },
    ],
    execute: async (args) => {
      const params = new URLSearchParams();
      if (args.q) params.set('q', args.q as string);
      if (args.source) params.set('source', args.source as string);
      if (args.limit) params.set('limit', String(args.limit));
      const qs = params.toString();
      return apiFetch(`/api/v1/ai-security/research${qs ? `?${qs}` : ''}`);
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  BREACHVIP — Breach Database Search (REST-backed)
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'breach_vip_search',
    description:
      'Search the BreachVIP breach database (10B+ records, 1000+ datasets) by email, username, domain, IP, phone, password, or name. Returns metadata-only entries (record count + data-class labels; raw credentials never surfaced).',
    params: [
      {
        name: 'term',
        type: 'string',
        description: 'Search term (email, username, domain, IP, phone, name)',
        required: true,
      },
    ],
    execute: async (args) => {
      const params = new URLSearchParams({ term: args.term as string });
      return apiFetch(`/api/v1/breach?${params}`);
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  DARKNET INTEL — dn_* (43 tools across 13 providers)
  //  GreyNoise, AbuseIPDB, HIBP, ThreatFox, MalwareBazaar, OTX, Hybrid
  //  Analysis, IntelX, Pulsedive, Vulners, ransomware.live, URLhaus.
  //  All call REST routes via self.fetch (same as the MCP server).
  // ══════════════════════════════════════════════════════════════════════

  // Helper: generate a GET-route tool with string params.
  function dnGet(
    name: string,
    description: string,
    routeTemplate: (args: Record<string, unknown>) => string,
    params: { name: string; description: string; required: boolean }[]
  ): void {
    add({
      name,
      description,
      params: params.map((p) => ({ ...p, type: 'string' as const })),
      execute: async (args) => {
        const path = routeTemplate(args);
        return apiFetch(path);
      },
    });
  }

  // ── GreyNoise ──────────────────────────────────────────────────────
  dnGet(
    'dn_greynoise_check',
    'Quick check: is this IP a known scanner or known benign service? Returns classification only (benign/malicious/unknown). Free, no key.',
    (a) => `/api/v1/darknet-intel/greynoise/check?ip=${encodeURIComponent(String(a.ip))}`,
    [{ name: 'ip', description: 'IPv4 address to check', required: true }]
  );
  dnGet(
    'dn_greynoise_ip',
    'Full GreyNoise IP lookup: classification, tags, metadata, raw data. Free, no key.',
    (a) => `/api/v1/darknet-intel/greynoise/ip?ip=${encodeURIComponent(String(a.ip))}`,
    [{ name: 'ip', description: 'IPv4 address', required: true }]
  );

  // ── AbuseIPDB ──────────────────────────────────────────────────────
  dnGet(
    'dn_abuseipdb_check',
    'Check an IP address against AbuseIPDB. Returns abuse confidence score, country, usage type, and ISP.',
    (a) => `/api/v1/darknet-intel/abuseipdb/check?ip=${encodeURIComponent(String(a.ip))}`,
    [{ name: 'ip', description: 'IPv4 address', required: true }]
  );
  dnGet(
    'dn_abuseipdb_reports',
    'Get abuse reports for an IP from AbuseIPDB. Returns recent report entries with categories and comments.',
    (a) => `/api/v1/darknet-intel/abuseipdb/reports?ip=${encodeURIComponent(String(a.ip))}`,
    [{ name: 'ip', description: 'IPv4 address', required: true }]
  );
  dnGet(
    'dn_abuseipdb_blacklist',
    'Get the AbuseIPDB blacklist (IPs with high abuse confidence). Optional limit and confidence minimum.',
    (a) => {
      const params = new URLSearchParams();
      if (a.limit) params.set('limit', String(a.limit));
      if (a.confidenceMinimum) params.set('confidenceMinimum', String(a.confidenceMinimum));
      return `/api/v1/darknet-intel/abuseipdb/blacklist${params.toString() ? `?${params}` : ''}`;
    },
    [
      { name: 'limit', description: 'Max results (default 10000)', required: false },
      { name: 'confidenceMinimum', description: 'Min abuse confidence score (0-100)', required: false },
    ]
  );
  dnGet(
    'dn_abuseipdb_check_block',
    'Check a network block (CIDR) against AbuseIPDB.',
    (a) => `/api/v1/darknet-intel/abuseipdb/check-block?network=${encodeURIComponent(String(a.network))}`,
    [{ name: 'network', description: 'CIDR network block, e.g. 192.168.0.0/24', required: true }]
  );

  // ── HIBP (Have I Been Pwned) ──────────────────────────────────────
  dnGet(
    'dn_hibp_latest',
    'Get the most recently added data breaches from HIBP. Free, no key.',
    () => '/api/v1/darknet-intel/hibp/latest',
    []
  );
  dnGet(
    'dn_hibp_breach',
    'Get details about a specific breach from HIBP by name.',
    (a) => `/api/v1/darknet-intel/hibp/breach?name=${encodeURIComponent(String(a.name))}`,
    [{ name: 'name', description: 'Breach name', required: true }]
  );
  dnGet(
    'dn_hibp_data_classes',
    'List all HIBP data classes (types of data compromised in breaches).',
    () => '/api/v1/darknet-intel/hibp/data-classes',
    []
  );
  //  ── HIBP password (POST body — plaintext must not ride in URLs) ────
  add({
    name: 'dn_hibp_password',
    description: 'Check if a password has appeared in known data breaches (HIBP).',
    params: [{ name: 'password', description: 'Password to check', required: true, type: 'string' as const }],
    execute: async (args) => {
      return apiFetchWithMethod('/api/v1/darknet-intel/hibp/password', 'POST', {
        password: String(args.password ?? ''),
      });
    },
  });

  // ── ThreatFox (abuse.ch) ─────────────────────────────────────────
  dnGet(
    'dn_threatfox_iocs',
    'Get recent ThreatFox IOCs (malicious indicators) from the last N days. Free, no key.',
    (a) => `/api/v1/darknet-intel/abusech/threatfox-iocs?days=${a.days ?? 3}`,
    [{ name: 'days', description: 'Number of days back (default 3)', required: false }]
  );
  dnGet(
    'dn_threatfox_search',
    'Search ThreatFox for an IOC (IP, domain, URL, hash). Returns malware family, confidence, tags.',
    (a) => `/api/v1/darknet-intel/abusech/threatfox-search?q=${encodeURIComponent(String(a.q))}`,
    [{ name: 'q', description: 'IOC value to search', required: true }]
  );
  dnGet(
    'dn_threatfox_tag',
    'Get ThreatFox IOCs by tag. Returns all IOCs tagged with the given value.',
    (a) =>
      `/api/v1/darknet-intel/abusech/threatfox-tag?tag=${encodeURIComponent(String(a.tag))}${a.limit ? `&limit=${a.limit}` : ''}`,
    [
      { name: 'tag', description: 'Tag to search', required: true },
      { name: 'limit', description: 'Max results', required: false },
    ]
  );
  dnGet(
    'dn_threatfox_malware',
    'Get ThreatFox IOCs by malware name. Returns all IOCs associated with the malware family.',
    (a) => `/api/v1/darknet-intel/abusech/threatfox-malware?malware=${encodeURIComponent(String(a.malware))}`,
    [{ name: 'malware', description: 'Malware name', required: true }]
  );

  // ── MalwareBazaar (abuse.ch) ──────────────────────────────────────
  dnGet(
    'dn_bazaar_hash',
    'Look up a malware sample by SHA-256 hash on MalwareBazaar. Returns signature, tags, file info.',
    (a) => `/api/v1/darknet-intel/abusech/bazaar-hash?hash=${encodeURIComponent(String(a.hash))}`,
    [{ name: 'hash', description: 'SHA-256 hash', required: true }]
  );
  dnGet(
    'dn_bazaar_recent',
    'Get recently uploaded malware samples from MalwareBazaar.',
    () => '/api/v1/darknet-intel/abusech/bazaar-recent',
    []
  );
  dnGet(
    'dn_bazaar_tag',
    'Get MalwareBazaar samples by tag.',
    (a) =>
      `/api/v1/darknet-intel/abusech/bazaar-tag?tag=${encodeURIComponent(String(a.tag))}${a.limit ? `&limit=${a.limit}` : ''}`,
    [
      { name: 'tag', description: 'Tag to search', required: true },
      { name: 'limit', description: 'Max results', required: false },
    ]
  );

  // ── URLhaus (abuse.ch) ────────────────────────────────────────────
  dnGet(
    'dn_urlhaus_lookup',
    'Look up a URL on URLhaus (malicious URL database). Returns status, threat, tags.',
    (a) => {
      const params = new URLSearchParams();
      if (a.url) params.set('url', String(a.url));
      if (a.host) params.set('host', String(a.host));
      return `/api/v1/darknet-intel/abusech/urlhaus?${params}`;
    },
    [
      { name: 'url', description: 'URL to check', required: false },
      { name: 'host', description: 'Hostname to check', required: false },
    ]
  );
  dnGet(
    'dn_urlhaus_tag',
    'Get URLhaus entries by tag.',
    (a) => `/api/v1/darknet-intel/abusech/urlhaus-tag?tag=${encodeURIComponent(String(a.tag))}`,
    [{ name: 'tag', description: 'Tag to search', required: true }]
  );

  // ── OTX (AlienVault) ──────────────────────────────────────────────
  dnGet(
    'dn_otx_ip',
    'Look up an IP on AlienVault OTX. Returns pulses, indicators, threat data.',
    (a) => `/api/v1/darknet-intel/otx/ip?ip=${encodeURIComponent(String(a.ip))}`,
    [{ name: 'ip', description: 'IP address', required: true }]
  );
  dnGet(
    'dn_otx_domain',
    'Look up a domain on AlienVault OTX. Returns pulses, indicators, threat data.',
    (a) => `/api/v1/darknet-intel/otx/domain?domain=${encodeURIComponent(String(a.domain))}`,
    [{ name: 'domain', description: 'Domain name', required: true }]
  );
  dnGet(
    'dn_otx_hash',
    'Look up a file hash on AlienVault OTX. Returns pulses, indicators, threat data.',
    (a) => `/api/v1/darknet-intel/otx/hash?hash=${encodeURIComponent(String(a.hash))}`,
    [{ name: 'hash', description: 'File hash (SHA-256, MD5, SHA-1)', required: true }]
  );
  dnGet(
    'dn_otx_cve',
    'Look up a CVE on AlienVault OTX. Returns pulses, indicators, references.',
    (a) => `/api/v1/darknet-intel/otx/cve?cve=${encodeURIComponent(String(a.cve))}`,
    [{ name: 'cve', description: 'CVE ID, e.g. CVE-2024-3094', required: true }]
  );

  // ── Pulsedive ─────────────────────────────────────────────────────
  dnGet(
    'dn_pulsedive_indicator',
    'Look up an indicator (IP, domain, URL, or hash) on Pulsedive: risk level, threats, feeds, linked indicators. Free, no key.',
    (a) =>
      `/api/v1/darknet-intel/pulsedive/indicator?type=${a.type ?? 'ip'}&value=${encodeURIComponent(String(a.value))}`,
    [
      { name: 'type', description: 'Indicator type: ip, domain, url, hash', required: true },
      { name: 'value', description: 'Indicator value', required: true },
    ]
  );
  dnGet(
    'dn_pulsedive_search',
    'Search Pulsedive for indicators by query. Free, no key.',
    (a) => `/api/v1/darknet-intel/pulsedive/search?q=${encodeURIComponent(String(a.q))}`,
    [{ name: 'q', description: 'Search query', required: true }]
  );
  dnGet(
    'dn_pulsedive_explore',
    'Explore linked indicators on Pulsedive from a given indicator. Free, no key.',
    (a) => `/api/v1/darknet-intel/pulsedive/explore?indicator=${encodeURIComponent(String(a.indicator))}`,
    [{ name: 'indicator', description: 'Indicator value to explore', required: true }]
  );

  // ── Vulners ───────────────────────────────────────────────────────
  dnGet(
    'dn_vulners_search',
    'Search Vulners for vulnerabilities and exploits by query. Free, no key.',
    () => '/api/v1/darknet-intel/vulners/search',
    []
  );
  dnGet(
    'dn_vulners_id',
    'Get a specific Vulners entry by ID. Free, no key.',
    (a) => `/api/v1/darknet-intel/vulners/id?id=${encodeURIComponent(String(a.id))}`,
    [{ name: 'id', description: 'Vulners entry ID', required: true }]
  );
  dnGet(
    'dn_vulners_exploit',
    'Search Vulners for exploits. Free, no key.',
    () => '/api/v1/darknet-intel/vulners/exploit',
    []
  );

  // ── IntelX (IntelX) ───────────────────────────────────────────────
  dnGet(
    'dn_intelx_search',
    'Search IntelX for leaks, breaches, paste sites. Returns search results.',
    (a) => `/api/v1/darknet-intel/intelx/search?q=${encodeURIComponent(String(a.q))}`,
    [{ name: 'q', description: 'Search query', required: true }]
  );
  dnGet(
    'dn_intelx_search_results',
    'Get IntelX search results by search ID.',
    (a) => `/api/v1/darknet-intel/intelx/results?id=${encodeURIComponent(String(a.id))}`,
    [{ name: 'id', description: 'Search ID from intelx/search', required: true }]
  );
  dnGet(
    'dn_intelx_phonebook',
    'IntelX phonebook search — find email addresses and credentials by query.',
    (a) => `/api/v1/darknet-intel/intelx/phonebook?q=${encodeURIComponent(String(a.q))}`,
    [{ name: 'q', description: 'Search query', required: true }]
  );
  dnGet(
    'dn_intelx_phonebook_results',
    'Get IntelX phonebook search results by search ID.',
    (a) => `/api/v1/darknet-intel/intelx/phonebook-results?id=${encodeURIComponent(String(a.id))}`,
    [{ name: 'id', description: 'Search ID from intelx/phonebook', required: true }]
  );

  // ── Hybrid Analysis ───────────────────────────────────────────────
  dnGet(
    'dn_hybrid_search',
    'Search Hybrid Analysis for a file hash. Returns malware reports, verdicts, signatures.',
    (a) => `/api/v1/darknet-intel/hybrid/search?hash=${encodeURIComponent(String(a.hash))}`,
    [{ name: 'hash', description: 'File hash (SHA-256)', required: true }]
  );
  dnGet(
    'dn_hybrid_feed',
    'Get the Hybrid Analysis public feed of recent malware reports.',
    () => '/api/v1/darknet-intel/hybrid/feed',
    []
  );

  // ── ransomware.live ──────────────────────────────────────────────
  dnGet(
    'dn_ransomware_group',
    'Get a ransomware group profile from ransomware.live: description, onion URLs, TTPs, tools, victim count.',
    (a) => `/api/v1/darknet-intel/ransomware/group?name=${encodeURIComponent(String(a.name))}`,
    [{ name: 'name', description: 'Group name', required: true }]
  );
  dnGet(
    'dn_ransomware_victims',
    'Get victims of a ransomware group from ransomware.live.',
    (a) => `/api/v1/darknet-intel/ransomware/victims?name=${encodeURIComponent(String(a.name))}`,
    [{ name: 'name', description: 'Group name', required: true }]
  );
  dnGet(
    'dn_ransomware_search',
    'Search ransomware.live for a group or keyword.',
    (a) => `/api/v1/darknet-intel/ransomware/search?q=${encodeURIComponent(String(a.q))}`,
    [{ name: 'q', description: 'Search query', required: true }]
  );
  dnGet(
    'dn_ransomware_country',
    'Get ransomware victims by country code from ransomware.live.',
    (a) => `/api/v1/darknet-intel/ransomware/country?code=${encodeURIComponent(String(a.code))}`,
    [{ name: 'code', description: 'ISO country code', required: true }]
  );
  dnGet(
    'dn_ransomware_sector',
    'Get ransomware victims by sector from ransomware.live.',
    (a) => `/api/v1/darknet-intel/ransomware/sector?sector=${encodeURIComponent(String(a.sector))}`,
    [{ name: 'sector', description: 'Sector name', required: true }]
  );
  dnGet(
    'dn_ransomlook_groups',
    'List all ransomware groups from RansomLook.',
    () => '/api/v1/darknet-intel/ransomware/ransomlook-groups',
    []
  );
  dnGet(
    'dn_ransomlook_recent',
    'Get recent ransomware victims from RansomLook.',
    () => '/api/v1/darknet-intel/ransomware/ransomlook-recent',
    []
  );

  // ── Sources ───────────────────────────────────────────────────────
  dnGet(
    'dn_sources',
    'List all available darknet intel data sources with configuration status, API key status, tool counts, and free/paid indicators.',
    () => '/api/v1/darknet-intel/sources',
    []
  );

  // ══════════════════════════════════════════════════════════════════════
  //  HUDSONROCK — hr_* (infostealer leaks, stealer logs)
  // ══════════════════════════════════════════════════════════════════════

  dnGet(
    'hr_search_email',
    'Search for compromised credentials by email via Hudson Rock Cavalier API. Returns infostealer infections, stealer families, compromised URLs, and credential types.',
    (a) => `/api/v1/breach/hudsonrock?email=${encodeURIComponent(String(a.email))}`,
    [{ name: 'email', description: 'Email address to search', required: true }]
  );
  dnGet(
    'hr_search_domain',
    'Search Hudson Rock for infostealer infections targeting a domain. Returns employee credentials and machine infections.',
    (a) => `/api/v1/hudsonrock/domain-overview?domain=${encodeURIComponent(String(a.domain))}`,
    [{ name: 'domain', description: 'Domain name', required: true }]
  );
  dnGet(
    'hr_search_username',
    'Search Hudson Rock for compromised usernames from infostealer logs.',
    (a) => `/api/v1/hudsonrock/username?username=${encodeURIComponent(String(a.username))}`,
    [{ name: 'username', description: 'Username to search', required: true }]
  );
  dnGet(
    'hr_search_ip',
    'Search Hudson Rock for infections associated with an IP address.',
    (a) => `/api/v1/hudsonrock/ip?ip=${encodeURIComponent(String(a.ip))}`,
    [{ name: 'ip', description: 'IP address', required: true }]
  );
  dnGet(
    'hr_domain_overview',
    'Get a Hudson Rock domain overview: infected employees, machines, and credential exposure.',
    (a) => `/api/v1/hudsonrock/domain-overview?domain=${encodeURIComponent(String(a.domain))}`,
    [{ name: 'domain', description: 'Domain name', required: true }]
  );
  dnGet(
    'hr_third_party_risk',
    'Assess third-party risk for a domain via Hudson Rock: infected vendors, supply chain exposure.',
    (a) => `/api/v1/hudsonrock/assessment?domain=${encodeURIComponent(String(a.domain))}`,
    [{ name: 'domain', description: 'Domain name', required: true }]
  );
  dnGet(
    'hr_infection_analysis',
    'Analyze infostealer infections by stealer family via Hudson Rock.',
    (a) => `/api/v1/hudsonrock/infection-analysis?stealer=${encodeURIComponent(String(a.stealer))}`,
    [{ name: 'stealer', description: 'Stealer family name (e.g. RedLine, Raccoon)', required: true }]
  );

  // ══════════════════════════════════════════════════════════════════════
  //  NOTEBOOKS — notebook_* (investigation notebooks)
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'notebook_create',
    description: 'Create a new investigation notebook for tracking findings, IOCs, and notes.',
    params: [
      { name: 'title', type: 'string', description: 'Notebook title', required: true },
      { name: 'description', type: 'string', description: 'Brief summary', required: false },
    ],
    execute: async (args) => {
      return apiFetchWithMethod('/api/v1/notebooks', 'POST', { title: args.title, description: args.description });
    },
  });
  dnGet('notebook_list', 'List investigation notebooks.', () => '/api/v1/notebooks', []);
  dnGet(
    'notebook_get',
    'Get a specific investigation notebook by ID.',
    (a) => `/api/v1/notebooks/${encodeURIComponent(String(a.id))}`,
    [{ name: 'id', description: 'Notebook ID', required: true }]
  );

  // ══════════════════════════════════════════════════════════════════════
  //  WORKSPACES — ws_* (AEAD investigation workspaces)
  // ══════════════════════════════════════════════════════════════════════

  dnGet('ws_list', 'List investigation workspaces for AEAD lifecycle tracking.', () => '/api/v1/workspaces', []);
  dnGet(
    'ws_get',
    'Get a specific investigation workspace by ID.',
    (a) => `/api/v1/workspaces/${encodeURIComponent(String(a.id))}`,
    [{ name: 'id', description: 'Workspace ID', required: true }]
  );
  dnGet(
    'ws_workflow_summary',
    'Get the workflow summary for an investigation workspace.',
    (a) => `/api/v1/workspaces/${encodeURIComponent(String(a.id))}/workflow/summary`,
    [{ name: 'id', description: 'Workspace ID', required: true }]
  );
  dnGet(
    'ws_export_stix',
    'Export a workspace as STIX 2.1 format.',
    (a) => `/api/v1/workspaces/${encodeURIComponent(String(a.id))}/export?format=flat`,
    [{ name: 'id', description: 'Workspace ID', required: true }]
  );

  // ══════════════════════════════════════════════════════════════════════
  //  PASSIVE DNS + IOC WATCHLIST + OSINT
  // ══════════════════════════════════════════════════════════════════════

  dnGet(
    'passive_dns_reverse',
    'Reverse DNS lookup: find all domains pointing to an IP via passive DNS.',
    (a) => `/api/v1/passive-dns/reverse?ip=${encodeURIComponent(String(a.ip))}`,
    [{ name: 'ip', description: 'IP address', required: true }]
  );
  dnGet(
    'ioc_watchlist_stats',
    'Get IOC watchlist statistics: total watched, alert counts, recent hits.',
    () => '/api/v1/ioc-watchlist/stats',
    []
  );
  dnGet(
    'phone_osint',
    'Phone number OSINT lookup: carrier, location, reputation, associated accounts.',
    (a) => `/api/v1/phone-osint?phone=${encodeURIComponent(String(a.phone))}`,
    [{ name: 'phone', description: 'Phone number (E.164 format)', required: true }]
  );
  dnGet(
    'wifi_investigation',
    'WiFi network investigation: SSID, BSSID, location, security type.',
    (a) => `/api/v1/wifi-investigation?query=${encodeURIComponent(String(a.query))}`,
    [{ name: 'query', description: 'SSID, BSSID, or location', required: true }]
  );

  // ══════════════════════════════════════════════════════════════════════
  //  CVE PoC + HEALTH + OSINT
  // ══════════════════════════════════════════════════════════════════════

  dnGet(
    'poc_scan',
    'Scan a CVE for public proof-of-concept exploits. Returns GitHub repos, PoC URLs, and exploit availability.',
    (a) => `/api/v1/cve-poc-scan?id=${encodeURIComponent(String(a.cve_id))}`,
    [{ name: 'cve_id', description: 'CVE ID, e.g. CVE-2024-3094', required: true }]
  );
  dnGet(
    'cve_health',
    'Get CVE health metrics: patch rate, exploit activity, EPSS trends across the fleet.',
    () => '/api/v1/cve-health',
    []
  );
  dnGet(
    'reverse_image_search',
    'Reverse image search: find where an image appears online (OSINT).',
    (a) => `/api/v1/reverse-image-search?url=${encodeURIComponent(String(a.url))}`,
    [{ name: 'url', description: 'Image URL', required: true }]
  );
  dnGet(
    'username_generate_patterns',
    'Generate username search patterns for OSINT investigations (name variants, leet-speak, common suffixes).',
    (a) => `/api/v1/username-osint/patterns?username=${encodeURIComponent(String(a.username))}`,
    [{ name: 'username', description: 'Username to generate patterns for', required: true }]
  );
  dnGet(
    'username_scrape_profiles',
    'Scrape user profiles across platforms for a username (OSINT).',
    (a) => `/api/v1/username-osint/profile?username=${encodeURIComponent(String(a.username))}`,
    [{ name: 'username', description: 'Username to search', required: true }]
  );

  // ══════════════════════════════════════════════════════════════════════
  //  ETDA — etda_* (504 APT threat actors)
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'etda_list_actors',
    description:
      'List APT threat actors from the ETDA Threat Group Cards. 504 actors (416 APT, 54 other, 34 unknown). Filter by category, country, MITRE, or keyword.',
    params: [
      {
        name: 'keyword',
        type: 'string',
        description: 'Substring match against slug/name/aliases/description',
        required: false,
      },
      { name: 'limit', type: 'number', description: 'Max actors (default 50)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadActorIndex(assets);
      return idx.actorIndex.slice(0, (args.limit as number) ?? 50);
    },
  });

  add({
    name: 'etda_get_actor',
    description:
      'Return the full ETDA threat actor body: aliases, country, sponsor, motivation, observed period, tools, operations, MITRE techniques.',
    params: [{ name: 'slug', type: 'string', description: 'Actor slug', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getActor(assets, args.slug as string);
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  SIGBASE — sigbase_* (Sigma rules + IOC database)
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'sigbase_list_rules',
    description: 'List Sigma detection rules from SigBase. Filter by keyword.',
    params: [
      { name: 'keyword', type: 'string', description: 'Substring match', required: false },
      { name: 'limit', type: 'number', description: 'Max rules (default 50)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadSigBaseIndex(assets);
      return filterYara(idx, { keyword: args.keyword as string | undefined, limit: (args.limit as number) ?? 50 });
    },
  });

  add({
    name: 'sigbase_list_iocs',
    description: 'List IOC entries from SigBase. Filter by type or keyword.',
    params: [
      { name: 'keyword', type: 'string', description: 'Substring match', required: false },
      { name: 'limit', type: 'number', description: 'Max IOCs (default 100)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadSigBaseIndex(assets);
      return filterSigBaseIocs(idx, {
        keyword: args.keyword as string | undefined,
        limit: (args.limit as number) ?? 100,
      });
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  BREACHWATCH — bw_* (breach database)
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'bw_list_breaches',
    description: 'List recent breach disclosures from BreachWatch. Filter by category, severity, or keyword.',
    params: [
      { name: 'keyword', type: 'string', description: 'Substring match against title/description', required: false },
      { name: 'limit', type: 'number', description: 'Max breaches (default 50)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadBwIndex(assets);
      return filterBreaches(idx, { keyword: args.keyword as string | undefined, limit: (args.limit as number) ?? 50 });
    },
  });

  add({
    name: 'bw_get_breach',
    description: 'Get a specific breach disclosure by slug from BreachWatch.',
    params: [{ name: 'slug', type: 'string', description: 'Breach slug', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getBwBreach(assets, args.slug as string);
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  CAMPAIGNS — campaigns_* (threat campaigns)
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'campaigns_list',
    description: 'List threat campaigns from the campaigns manifest. Filter by status, category, or keyword.',
    params: [
      { name: 'keyword', type: 'string', description: 'Substring match against title/description', required: false },
      { name: 'limit', type: 'number', description: 'Max campaigns (default 50)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadCampaignsIndex(assets);
      return listCampaigns(idx, { keyword: args.keyword as string | undefined, limit: (args.limit as number) ?? 50 });
    },
  });

  add({
    name: 'campaigns_get',
    description: 'Get a specific threat campaign by slug.',
    params: [{ name: 'slug', type: 'string', description: 'Campaign slug', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadCampaignsIndex(assets);
      return getCampaign(idx, args.slug as string);
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  REPORTS — reports_* (threat intel reports)
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'reports_list',
    description: 'List threat intelligence reports. Filter by category or keyword.',
    params: [
      { name: 'keyword', type: 'string', description: 'Substring match against title/summary', required: false },
      { name: 'limit', type: 'number', description: 'Max reports (default 50)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadReportsIndex(assets);
      return listReports(idx, { keyword: args.keyword as string | undefined, limit: (args.limit as number) ?? 50 });
    },
  });

  add({
    name: 'reports_get',
    description: 'Get a specific threat intelligence report by slug.',
    params: [{ name: 'slug', type: 'string', description: 'Report slug', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadReportsIndex(assets);
      return getReport(idx, args.slug as string);
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  DAILY BRIEFS — db_* (AI-generated intelligence briefs)
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'db_list_briefs',
    description:
      'List available daily intelligence briefs (cyber, deepfake, disaster, maritime, water, french). Filter by type or date range.',
    params: [
      {
        name: 'type',
        type: 'string',
        description: 'Brief type: cyber, deepfake, disaster, maritime, water, french',
        required: false,
      },
      { name: 'limit', type: 'number', description: 'Max briefs (default 50)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadDbIndex(assets);
      return filterBriefs(idx, {
        type: args.type as NonNullable<Parameters<typeof filterBriefs>[1]>['type'],
        limit: (args.limit as number) ?? 50,
      });
    },
  });

  add({
    name: 'db_get_brief',
    description:
      'Get a specific daily intelligence brief by type and date. Use db_list_briefs first to discover dates.',
    params: [
      { name: 'type', type: 'string', description: 'Brief type: cyber, deepfake, disaster, maritime', required: true },
      { name: 'date', type: 'string', description: 'Brief date (YYYY-MM-DD)', required: true },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getDbBrief(assets, args.type as Parameters<typeof getDbBrief>[1], args.date as string);
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  AI THREATS — ai_threats_* (AI/LLM-related threats)
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'ai_threats_list',
    description:
      'List AI/LLM-related threats (prompt injection, model theft, data poisoning). Filter by category or keyword.',
    params: [
      { name: 'keyword', type: 'string', description: 'Substring match', required: false },
      { name: 'limit', type: 'number', description: 'Max threats (default 50)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadAiThreatsIndex(assets);
      return filterThreats(idx, { keyword: args.keyword as string | undefined, limit: (args.limit as number) ?? 50 });
    },
  });

  add({
    name: 'ai_threats_get',
    description: 'Get a specific AI/LLM threat by slug.',
    params: [{ name: 'slug', type: 'string', description: 'Threat slug', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getAiThreat(assets, args.slug as string);
    },
  });

  // ── Ransomware Groups directory (620 leak sites) ──
  add({
    name: 'ransom_groups_list',
    description:
      'List ransomware leak-site groups: status, 7d victims, profiles. Filter by keyword, status, active-week, profile; sort by recent/victims/name.',
    params: [
      { name: 'q', type: 'string', description: 'Keyword across slug, name, blurb', required: false },
      { name: 'status', type: 'string', description: 'online | offline | unknown', required: false },
      { name: 'activeWeek', type: 'boolean', description: 'Victims in last 7 days', required: false },
      { name: 'hasProfile', type: 'boolean', description: 'Enriched profile only', required: false },
      { name: 'sort', type: 'string', description: 'recent | victims | name', required: false },
      { name: 'limit', type: 'number', description: 'Max groups (default 100)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadRansomwareGroupsIndex(assets);
      const status = args.status as string | undefined;
      const sort = args.sort as string | undefined;
      return {
        total: idx.counts.groups,
        counts: idx.counts,
        groups: filterRansomwareGroups(idx, {
          q: args.q as string | undefined,
          status: status === 'online' || status === 'offline' || status === 'unknown' ? status : undefined,
          activeWeek: args.activeWeek as boolean | undefined,
          hasProfile: args.hasProfile as boolean | undefined,
          sort: sort === 'name' || sort === 'victims' ? sort : 'recent',
          limit: (args.limit as number) ?? 100,
        }),
      };
    },
  });

  add({
    name: 'ransom_group_get',
    description: 'Full ransomware group body: mirrors, victim sample, abridged profile meta.',
    params: [{ name: 'slug', type: 'string', description: 'Group slug, e.g. akira', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getRansomwareGroup(assets, String(args.slug).toLowerCase());
    },
  });

  // ── AI Escape Watch (containment-failure registry) ──
  add({
    name: 'escape_list',
    description:
      'List AI agent containment-failure incidents with CBS scores. Filter by klass, sev, tier, guardrail, autonomy, keyword.',
    params: [
      { name: 'klass', type: 'string', description: 'Failure class', required: false },
      { name: 'sev', type: 'string', description: 'critical | severe | notable | contained', required: false },
      { name: 'tier', type: 'string', description: 'Evidence tier A|B|C|D|X', required: false },
      { name: 'guardrail', type: 'string', description: 'Absent guardrail, e.g. EGRESS', required: false },
      { name: 'autonomous', type: 'boolean', description: 'Autonomous crossings only', required: false },
      { name: 'q', type: 'string', description: 'Keyword', required: false },
      { name: 'limit', type: 'number', description: 'Max incidents (default 100)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadEscapeIndex(assets);
      const klass = args.klass as string | undefined;
      const sev = args.sev as string | undefined;
      const tier = args.tier as string | undefined;
      return {
        total: idx.stats.entries,
        incidents: filterEscapes(idx, {
          klass:
            klass === 'containment-breach' ||
            klass === 'agent-hijack' ||
            klass === 'supply-chain' ||
            klass === 'tool-misuse' ||
            klass === 'injection'
              ? klass
              : undefined,
          sev: sev === 'critical' || sev === 'severe' || sev === 'notable' || sev === 'contained' ? sev : undefined,
          tier: tier === 'A' || tier === 'B' || tier === 'C' || tier === 'D' || tier === 'X' ? tier : undefined,
          guardrail: args.guardrail as string | undefined,
          autonomous: args.autonomous as boolean | undefined,
          q: args.q as string | undefined,
          limit: (args.limit as number) ?? 100,
        }),
      };
    },
  });

  add({
    name: 'escape_get',
    description: 'Full incident docket: assigned task, containment chain, guardrails, sources.',
    params: [{ name: 'id', type: 'string', description: 'Incident id, e.g. CB-2026-0010', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getEscapeIncident(assets, String(args.id).toUpperCase());
    },
  });

  add({
    name: 'escape_stats',
    description: 'Registry stats, guardrail counts, timeline buckets, guardrail definitions, trackers.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadEscapeIndex(assets);
      const [guardrails, trackers] = await Promise.all([loadEscapeGuardrails(assets), loadEscapeTrackers(assets)]);
      return {
        stats: idx.stats,
        guardrailCounts: idx.guardrailCounts,
        timeline: escapeTimelineBuckets(idx),
        guardrails,
        trackers,
      };
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  REST-BACKED TOOLS (33 remaining MCP tools via self.fetch)
  // ══════════════════════════════════════════════════════════════════════

  // Breach + IOC lifecycle
  dnGet(
    'check_breach',
    'Check if a target (email/domain/username) appears in breach databases.',
    (a) => `/api/v1/breach/email?email=${encodeURIComponent(String(a.target))}`,
    [{ name: 'target', description: 'Email/domain/username to check', required: true }]
  );
  dnGet('get_today_briefing', "Get today's threat intelligence briefing.", () => '/api/v1/briefings/today', []);
  dnGet('list_briefings', 'List available threat intelligence briefings.', () => '/api/v1/briefings/list', []);
  dnGet(
    'briefings_related',
    'Find prior briefings related to a given briefing — links by shared IOCs (domains/IPs/hashes/URL hosts) or shared tactic keywords, ranked by match count then severity. Case-triage linkage.',
    (a) =>
      `/api/v1/briefings/related?slug=${encodeURIComponent(String(a.slug))}${
        a.limit ? `&limit=${encodeURIComponent(String(a.limit))}` : ''
      }`,
    [
      { name: 'slug', description: 'Briefing slug, e.g. daily-2026-08-18', required: true },
      { name: 'limit', description: 'Max related briefings (default 5)', required: false },
    ]
  );
  dnGet(
    'get_feed_status',
    'Get the status of all threat intelligence feeds (health, last fetch, error count).',
    () => '/api/v1/feed-status',
    []
  );
  dnGet('get_live_iocs', 'Get live IOC stream from all sources.', () => '/api/v1/live-iocs', []);
  dnGet(
    'get_trending_iocs',
    'Get trending IOCs from the IOC lifecycle tracker.',
    () => '/api/v1/ioc-lifecycle/trending',
    []
  );
  dnGet('cve_poc_map', 'Get a map of CVEs to public proof-of-concept exploits.', () => '/api/v1/cve-poc-map', []);
  dnGet('cyber_news', 'Get recent cybersecurity news headlines.', () => '/api/v1/cyber-news', []);

  // Extraction tools (POST)
  add({
    name: 'extract_ttps',
    description: 'Extract MITRE ATT&CK techniques from a text report or IOCs.',
    params: [{ name: 'text', type: 'string', description: 'Text to extract TTPs from', required: true }],
    execute: async (args) => apiFetchWithMethod('/api/v1/ttp-extract', 'POST', { text: args.text }),
  });
  add({
    name: 'extract_fivew',
    description: 'Extract the Five Ws (who/what/when/where/why) from a threat report.',
    params: [{ name: 'text', type: 'string', description: 'Text to extract from', required: true }],
    execute: async (args) => apiFetchWithMethod('/api/v1/fivew', 'POST', { text: args.text }),
  });
  add({
    name: 'extract_iocs_from_image',
    description: 'Extract IOCs from an image (screenshot of threat intel).',
    params: [{ name: 'url', type: 'string', description: 'Image URL', required: true }],
    execute: async (args) => apiFetchWithMethod('/api/v1/image-ioc', 'POST', { url: args.url }),
  });
  add({
    name: 'validate_yara_rule',
    description: 'Validate a YARA rule syntax.',
    params: [{ name: 'rule', type: 'string', description: 'YARA rule text', required: true }],
    execute: async (args) => apiFetchWithMethod('/api/v1/yara/validate', 'POST', { rule: args.rule }),
  });
  add({
    name: 'validate_detection_rule',
    description:
      'Validate a detection rule before use: YARA (structure, string refs, hex tokens, dup names), Sigma (schema + logsource + detection + condition identifiers), Suricata/Snort (header grammar, msg/sid/rev), osquery (read-only guard, paren balance, known tables).',
    params: [
      {
        name: 'kind',
        type: 'string',
        description: 'Rule kind (yara | sigma | suricata | snort | osquery)',
        required: true,
      },
      { name: 'source', type: 'string', description: 'Full rule text to validate', required: true },
    ],
    execute: async (args) =>
      apiFetchWithMethod('/api/v1/rules/validate', 'POST', { kind: args.kind, source: args.source }),
  });
  add({
    name: 'convert_sigma_rule',
    description:
      'Convert a Sigma rule to Splunk SPL or Microsoft Sentinel KQL. Handles field modifiers, multi-value lists, N-of expansions, optional field-name mapping.',
    params: [
      { name: 'yaml', type: 'string', description: 'Sigma rule YAML source', required: true },
      { name: 'target', type: 'string', description: 'Target language (splunk | kql)', required: true },
      { name: 'field_map_json', type: 'string', description: 'Optional JSON field-name map', required: false },
    ],
    execute: async (args) => {
      let fieldNameMap: Record<string, string> | undefined;
      if (args.field_map_json) {
        try {
          fieldNameMap = JSON.parse(String(args.field_map_json)) as Record<string, string>;
        } catch {
          return { error: 'field_map_json is not valid JSON' };
        }
      }
      return apiFetchWithMethod('/api/v1/rules/sigma/convert', 'POST', {
        yaml: args.yaml,
        target: args.target,
        fieldNameMap,
      });
    },
  });
  add({
    name: 'extract_observables_fast',
    description:
      'Deterministic regex-based IOC extraction from raw text — no AI. Handles defanged indicators (hxxp, [.], [at], [dot]); extracts IPs, domains, URLs, emails, hashes, CVEs, mutexes, registry keys, file paths, crypto addresses with positions.',
    params: [
      { name: 'text', type: 'string', description: 'Raw text (max 500k chars)', required: true },
      { name: 'max_hits', type: 'number', description: 'Cap on unique observables (default 2000)', required: false },
    ],
    execute: async (args) =>
      apiFetchWithMethod('/api/v1/observables/extract', 'POST', {
        text: String(args.text ?? '').slice(0, 500_000),
        ...(args.max_hits ? { maxHits: Number(args.max_hits) } : {}),
      }),
  });
  add({
    name: 'get_recipe',
    description:
      'Fetch a proven multi-step investigation playbook (file triage, phishing email, C2 beacon, DNS tunnel hunt, report IOC sweep). Returns ordered steps with tool names and argument templates.',
    params: [
      {
        name: 'recipe_id',
        type: 'string',
        description:
          'Playbook id (file-triage | phishing-email | c2-identification | dns-tunnel-hunt | report-ioc-sweep)',
        required: true,
      },
    ],
    execute: async (args) => {
      const { getRecipeDetail, RECIPES } = await import('./recipes');
      const recipe = getRecipeDetail(String(args.recipe_id));
      if (!recipe) return { error: `unknown recipe "${String(args.recipe_id)}"`, available: RECIPES.map((r) => r.id) };
      return { ok: true, ...recipe };
    },
  });
  // ── Velociraptor endpoint acquisition bridge ──────────────────────
  add({
    name: 'velo_list_clients',
    description:
      'List Velociraptor-managed endpoints (hostname, OS, labels, last-seen). Optional hostname search. Degrades to {configured:false} when VELO_API_URL is not set.',
    params: [
      { name: 'search', type: 'string', description: 'Hostname/client-id filter', required: false },
      { name: 'limit', type: 'number', description: 'Max clients (default 50)', required: false },
    ],
    execute: async (args) => {
      const p = new URLSearchParams();
      if (args.search) p.set('search', String(args.search));
      if (args.limit) p.set('limit', String(Math.min(Number(args.limit), 500)));
      const qs = p.toString() ? `?${p}` : '';
      return apiFetchWithMethod(`/api/v1/velociraptor/clients${qs}`, 'GET');
    },
  });
  add({
    name: 'velo_get_client',
    description: 'Get one managed endpoint by client id (C.xxxx).',
    params: [{ name: 'client_id', type: 'string', description: "Client id ('C.1234')", required: true }],
    execute: async (args) =>
      apiFetchWithMethod('/api/v1/velociraptor/client', 'POST', { client_id: String(args.client_id) }),
  });
  add({
    name: 'velo_list_flows',
    description: 'List recent collections on an endpoint — artifact names, state, created time.',
    params: [
      { name: 'client_id', type: 'string', description: 'Velociraptor client id', required: true },
      { name: 'limit', type: 'number', description: 'Max flows (default 20)', required: false },
    ],
    execute: async (args) =>
      apiFetchWithMethod('/api/v1/velociraptor/flows', 'POST', {
        client_id: String(args.client_id),
        ...(args.limit ? { limit: Number(args.limit) } : {}),
      }),
  });
  add({
    name: 'velo_collect_artifact',
    description:
      'Launch a Velociraptor artifact collection on a managed endpoint (evidence acquisition). Returns flow id; poll with velo_get_flow_status then velo_get_flow_results.',
    params: [
      { name: 'client_id', type: 'string', description: 'Velociraptor client id', required: true },
      { name: 'artifacts', type: 'string', description: 'Comma-separated artifact names (max 10)', required: true },
      { name: 'parameters_json', type: 'string', description: 'Optional JSON artifact parameters', required: false },
      { name: 'urgent', type: 'boolean', description: 'Queue ahead of scheduled hunts', required: false },
    ],
    execute: async (args) => {
      let parameters: Record<string, string> | undefined;
      if (args.parameters_json) {
        try {
          parameters = JSON.parse(String(args.parameters_json)) as Record<string, string>;
        } catch {
          return { error: 'parameters_json is not valid JSON' };
        }
      }
      return apiFetchWithMethod('/api/v1/velociraptor/collect', 'POST', {
        client_id: String(args.client_id),
        artifacts: String(args.artifacts)
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean)
          .slice(0, 10),
        ...(parameters ? { parameters } : {}),
        urgent: args.urgent === true,
      });
    },
  });
  add({
    name: 'velo_get_flow_status',
    description: 'Poll a Velociraptor collection — state, duration, bytes collected.',
    params: [
      { name: 'client_id', type: 'string', description: 'Velociraptor client id', required: true },
      { name: 'flow_id', type: 'string', description: "Flow id ('F.xxxx')", required: true },
    ],
    execute: async (args) =>
      apiFetchWithMethod('/api/v1/velociraptor/flow', 'POST', {
        client_id: String(args.client_id),
        flow_id: String(args.flow_id),
      }),
  });
  add({
    name: 'velo_get_flow_results',
    description:
      'Fetch collected rows from a finished Velociraptor collection — the evidence payload for the investigation.',
    params: [
      { name: 'client_id', type: 'string', description: 'Velociraptor client id', required: true },
      { name: 'flow_id', type: 'string', description: 'Flow id', required: true },
      { name: 'artifact', type: 'string', description: 'Filter to one artifact', required: false },
      { name: 'offset', type: 'number', description: 'Row offset', required: false },
      { name: 'rows', type: 'number', description: 'Max rows (default 100, max 1000)', required: false },
    ],
    execute: async (args) =>
      apiFetchWithMethod('/api/v1/velociraptor/results', 'POST', {
        client_id: String(args.client_id),
        flow_id: String(args.flow_id),
        ...(args.artifact ? { artifact: String(args.artifact) } : {}),
        ...(args.offset ? { offset: Number(args.offset) } : {}),
        ...(args.rows ? { rows: Math.min(Number(args.rows), 1000) } : {}),
      }),
  });
  add({
    name: 'submit_sample_for_analysis',
    description:
      'Upload a suspicious file (base64, max ~32MB) to analysis providers: Hybrid Analysis detonation and/or VirusTotal multi-engine scan. Poll with get_sample_analysis_status.',
    params: [
      { name: 'data_base64', type: 'string', description: 'Base64-encoded sample bytes', required: true },
      { name: 'filename', type: 'string', description: 'Original filename', required: false },
      { name: 'providers', type: 'string', description: 'Comma-separated subset (default both)', required: false },
    ],
    execute: async (args) =>
      apiFetchWithMethod('/api/v1/sample-submission/upload', 'POST', {
        dataBase64: String(args.data_base64 ?? '').replace(/\s+/g, ''),
        ...(args.filename ? { filename: String(args.filename).slice(0, 200) } : {}),
        ...(args.providers
          ? {
              providers: String(args.providers)
                .split(',')
                .map((s) => s.trim())
                .filter(Boolean),
            }
          : {}),
      }),
  });
  add({
    name: 'get_sample_analysis_status',
    description:
      'Poll analysis results for a submitted sample: VT analysis stats and/or Hybrid Analysis detonation state + threat score.',
    params: [
      { name: 'virustotal_analysis_id', type: 'string', description: 'VT analysis id', required: false },
      { name: 'sha256', type: 'string', description: 'Sample SHA-256 (Hybrid Analysis)', required: false },
    ],
    execute: async (args) => {
      const vtId = args.virustotal_analysis_id ? String(args.virustotal_analysis_id) : '';
      const sha = args.sha256 ? String(args.sha256).toLowerCase() : '';
      if (!vtId && !sha) return { error: 'virustotal_analysis_id or sha256 required' };
      return apiFetchWithMethod('/api/v1/sample-submission/status', 'POST', {
        ...(vtId ? { virustotalAnalysisId: vtId } : {}),
        ...(sha ? { sha256: sha } : {}),
      });
    },
  });
  add({
    name: 'velo_create_hunt',
    description:
      'Launch a Velociraptor HUNT across all managed endpoints (or a label subset) — fleet-wide IOC sweep. Poll with velo_get_hunt.',
    params: [
      { name: 'artifacts', type: 'string', description: 'Comma-separated artifact names (max 10)', required: true },
      { name: 'parameters_json', type: 'string', description: 'Optional JSON artifact parameters', required: false },
      { name: 'label', type: 'string', description: 'Restrict to labeled endpoints', required: false },
      { name: 'expire_hours', type: 'number', description: 'Hunt expiry hours', required: false },
    ],
    execute: async (args) => {
      let parameters: Record<string, string> | undefined;
      if (args.parameters_json) {
        try {
          parameters = JSON.parse(String(args.parameters_json)) as Record<string, string>;
        } catch {
          return { error: 'parameters_json is not valid JSON' };
        }
      }
      return apiFetchWithMethod('/api/v1/velociraptor/hunts/create', 'POST', {
        artifacts: String(args.artifacts)
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean)
          .slice(0, 10),
        ...(parameters ? { parameters } : {}),
        ...(args.label ? { label: String(args.label) } : {}),
        ...(args.expire_hours ? { expire_hours: Number(args.expire_hours) } : {}),
      });
    },
  });
  add({
    name: 'velo_get_hunt',
    description: 'Poll a Velociraptor hunt — state, scheduled/completed/erroring client counts.',
    params: [{ name: 'hunt_id', type: 'string', description: "Hunt id ('H.xxxx')", required: true }],
    execute: async (args) => apiFetchWithMethod('/api/v1/velociraptor/hunt', 'POST', { hunt_id: String(args.hunt_id) }),
  });
  add({
    name: 'velo_list_hunts',
    description: 'List recent Velociraptor hunts — descriptions, states, client completion counts.',
    params: [{ name: 'limit', type: 'number', description: 'Max hunts (default 20)', required: false }],
    execute: async (args) =>
      apiFetchWithMethod('/api/v1/velociraptor/hunts', 'POST', {
        ...(args.limit ? { limit: Number(args.limit) } : {}),
      }),
  });
  add({
    name: 'share_saved_report',
    description:
      'Publish a saved report at a public capability-token share URL; optional MSSP branding (orgName/logoUrl/accent/footer/classification). Final delivery step after saving an investigation report.',
    params: [
      { name: 'report_id', type: 'string', description: 'Saved-report id', required: true },
      { name: 'branding_json', type: 'string', description: 'Optional branding JSON object', required: false },
    ],
    execute: async (args) => {
      const base = `/api/v1/saved-reports/${encodeURIComponent(String(args.report_id))}`;
      if (args.branding_json) {
        try {
          await apiFetchWithMethod(`${base}/branding`, 'POST', { branding: JSON.parse(String(args.branding_json)) });
        } catch {
          /* non-fatal */
        }
      }
      return apiFetchWithMethod(`${base}/share`, 'POST', {});
    },
  });
  add({
    name: 'static_triage_file',
    description:
      'Static file triage from base64 bytes (max ~6MB): magic-byte family detection, hashes, entropy, PE header parse, packer signals, embedded artifacts. No execution.',
    params: [
      { name: 'data_base64', type: 'string', description: 'Base64-encoded file bytes', required: true },
      { name: 'filename', type: 'string', description: 'Filename hint', required: false },
    ],
    execute: async (args) => {
      const b64 = String(args.data_base64 ?? '').replace(/\s+/g, '');
      const approxBytes = Math.floor((b64.length * 3) / 4);
      if (!b64) return { error: 'data_base64 is required' };
      if (approxBytes > 8 * 1024 * 1024) return { error: `file too large (${approxBytes} bytes > 8MB)` };
      return apiFetchWithMethod('/api/v1/file/triage-static', 'POST', {
        dataBase64: b64,
        ...(args.filename ? { filename: String(args.filename) } : {}),
      });
    },
  });
  add({
    name: 'detect_c2_beaconing',
    description:
      'Score connection timestamps to one destination for C2 beacon periodicity: jitter ratio, payload-size consistency, 0-100 beacon score.',
    params: [
      {
        name: 'timestamps',
        type: 'string',
        description: 'Comma-separated timestamps (epoch ms or ISO)',
        required: true,
      },
      { name: 'destination', type: 'string', description: 'Destination ip or host:port', required: false },
      {
        name: 'bytes',
        type: 'string',
        description: 'Optional comma-separated byte counts per connection',
        required: false,
      },
    ],
    execute: async (args) => {
      const parse = (s: unknown) =>
        String(s ?? '')
          .split(',')
          .map((v) => v.trim())
          .filter(Boolean);
      const ts = parse(args.timestamps);
      if (ts.length < 4) return { error: 'need at least 4 timestamps' };
      const bytes = args.bytes ? parse(args.bytes).map(Number).filter(Number.isFinite) : undefined;
      return apiFetchWithMethod('/api/v1/net-analytics/beacon', 'POST', {
        timestamps: ts,
        ...(args.destination ? { destination: String(args.destination) } : {}),
        ...(bytes && bytes.length ? { bytes } : {}),
      });
    },
  });
  add({
    name: 'detect_dns_tunneling',
    description:
      'Heuristic DNS-tunneling detection over query names targeting one zone: label length/entropy/uniqueness → 0-100 tunnel score.',
    params: [
      { name: 'queries', type: 'string', description: 'Newline/comma-separated DNS query names', required: true },
      { name: 'zone', type: 'string', description: 'Authoritative zone; inferred when omitted', required: false },
    ],
    execute: async (args) => {
      const queries = String(args.queries ?? '')
        .split(/[\n,]+/)
        .map((q) => q.trim())
        .filter(Boolean);
      if (queries.length < 5) return { error: 'need at least 5 DNS queries' };
      return apiFetchWithMethod('/api/v1/net-analytics/dns-tunnel', 'POST', {
        queries,
        ...(args.zone ? { zone: String(args.zone) } : {}),
      });
    },
  });
  add({
    name: 'watch_domain_ct',
    description: 'Set up CT monitoring for a domain (certificate transparency watch).',
    params: [{ name: 'domain', type: 'string', description: 'Domain to watch', required: true }],
    execute: async (args) => apiFetchWithMethod('/api/v1/ct-monitor/watch', 'POST', { domain: args.domain }),
  });
  add({
    name: 'soc_cve_report',
    description: 'Generate a SOC CVE report in JSON format.',
    params: [{ name: 'cve', type: 'string', description: 'CVE ID', required: true }],
    execute: async (args) => apiFetchWithMethod('/api/v1/soc-cve-report/json', 'POST', { cve: args.cve }),
  });

  // Hudson Rock account + discovery
  dnGet(
    'hr_account',
    'Get Hudson Rock account info (infostealer infection summary).',
    () => '/api/v1/hudsonrock/account',
    []
  );
  dnGet(
    'hr_assets_discovery',
    'Discover assets via Hudson Rock (infected machines, credentials).',
    (a) => `/api/v1/hudsonrock/discovery?domain=${encodeURIComponent(String(a.domain))}`,
    [{ name: 'domain', description: 'Domain to discover assets for', required: true }]
  );

  // IOC watchlist
  dnGet('ioc_watchlist_list', 'List IOC watchlist entries.', () => '/api/v1/ioc-watchlist', []);
  dnGet('ioc_watchlist_alerts', 'Get IOC watchlist alerts (recent hits).', () => '/api/v1/ioc-watchlist/alerts', []);

  // Passive DNS
  dnGet(
    'passive_dns_query',
    'Query passive DNS records for a domain.',
    (a) => `/api/v1/passive-dns?domain=${encodeURIComponent(String(a.domain))}`,
    [{ name: 'domain', description: 'Domain to query', required: true }]
  );
  dnGet(
    'passive_dns_overlap',
    'Find domains that overlap (co-occur) with a given domain set.',
    (a) => `/api/v1/passive-dns/overlap?domains=${encodeURIComponent(String(a.domains))}`,
    [{ name: 'domains', description: 'Comma-separated domains', required: true }]
  );

  // Email registration
  dnGet(
    'email_list_registration_platforms',
    'List email registration check platforms (which sites an email is registered on).',
    () => '/api/v1/email-registration/platforms',
    []
  );

  // Notebook CRUD
  add({
    name: 'notebook_add_entry',
    description: 'Add an entry to an investigation notebook.',
    params: [
      { name: 'notebook_id', type: 'string', description: 'Notebook ID', required: true },
      { name: 'content', type: 'string', description: 'Entry content', required: true },
    ],
    execute: async (args) =>
      apiFetchWithMethod(`/api/v1/notebooks/${encodeURIComponent(String(args.notebook_id))}/entries`, 'POST', {
        content: args.content,
      }),
  });
  add({
    name: 'notebook_delete',
    description: 'Delete an investigation notebook.',
    params: [{ name: 'id', type: 'string', description: 'Notebook ID', required: true }],
    execute: async (args) => apiFetchWithMethod(`/api/v1/notebooks/${encodeURIComponent(String(args.id))}`, 'DELETE'),
  });

  // Workspace CRUD
  dnGet('ws_create', 'Create a new investigation workspace.', () => '/api/v1/workspaces', []);
  add({
    name: 'ws_workflow_advance',
    description: 'Advance the workflow state of an investigation workspace.',
    params: [{ name: 'id', type: 'string', description: 'Workspace ID', required: true }],
    execute: async (args) =>
      apiFetchWithMethod(`/api/v1/workspaces/${encodeURIComponent(String(args.id))}/workflow/advance`, 'POST'),
  });

  // Telegram
  dnGet('tg_timeline', 'Get the Telegram threat intelligence timeline.', () => '/api/v1/tg-timeline', []);
  dnGet('tg_saved_searches_list', 'List saved Telegram searches.', () => '/api/v1/tg-saved-searches', []);
  add({
    name: 'tg_saved_search_create',
    description: 'Create a saved Telegram search.',
    params: [{ name: 'query', type: 'string', description: 'Search query', required: true }],
    execute: async (args) => apiFetchWithMethod('/api/v1/tg-saved-searches', 'POST', { query: args.query }),
  });
  add({
    name: 'tg_saved_search_delete',
    description: 'Delete a saved Telegram search.',
    params: [{ name: 'id', type: 'string', description: 'Search ID', required: true }],
    execute: async (args) =>
      apiFetchWithMethod(`/api/v1/tg-saved-searches/${encodeURIComponent(String(args.id))}`, 'DELETE'),
  });

  // ══════════════════════════════════════════════════════════════════════
  //  LIBRARY-DIRECT TOOLS (manifest loaders, Tor, OpenSanctions, etc.)
  // ══════════════════════════════════════════════════════════════════════

  // ── Webamon DTB (daily threat briefs) ─────────────────────────────
  add({
    name: 'wdtb_list_briefs',
    description: 'List Webamon daily threat briefs.',
    params: [{ name: 'limit', type: 'number', description: 'Max briefs (default 50)', required: false }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadWdtbIndex(assets);
      return filterWdtbBriefs(idx, { limit: (args.limit as number) ?? 50 });
    },
  });
  add({
    name: 'wdtb_get_brief',
    description: 'Get a Webamon daily threat brief by date.',
    params: [{ name: 'date', type: 'string', description: 'Date (YYYY-MM-DD)', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getWdtbBrief(assets, args.date as string);
    },
  });
  add({
    name: 'wdtb_latest',
    description: 'Get the latest Webamon daily threat brief.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getWdtbLatest(assets);
    },
  });

  // ── PCMedicalist ───────────────────────────────────────────────────
  add({
    name: 'pcm_list_digests',
    description: 'List PCMedicalist intelligence digests.',
    params: [{ name: 'limit', type: 'number', description: 'Max digests (default 50)', required: false }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadPcmIndex(assets);
      return filterPcmDigests(idx, { limit: (args.limit as number) ?? 50 });
    },
  });
  add({
    name: 'pcm_get_digest',
    description: 'Get a PCMedicalist digest by date.',
    params: [{ name: 'date', type: 'string', description: 'Date (YYYY-MM-DD)', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getPcmDigest(assets, args.date as string);
    },
  });
  add({
    name: 'pcm_get_latest_digest',
    description: 'Get the latest PCMedicalist digest.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getPcmLatest(assets);
    },
  });

  // ── OSS feeds ──────────────────────────────────────────────────────
  add({
    name: 'oss_feeds_list',
    description: 'List open-source intelligence feeds.',
    params: [{ name: 'limit', type: 'number', description: 'Max feeds (default 50)', required: false }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadOssFeedsIndex(assets);
      return filterFeeds(idx, { limit: (args.limit as number) ?? 50 });
    },
  });
  add({
    name: 'oss_feeds_get_category',
    description: 'Get OSS feeds by category.',
    params: [{ name: 'category', type: 'string', description: 'Category name', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getOssFeedsByCategory(assets, args.category as string);
    },
  });

  // ── OpenSanctions ──────────────────────────────────────────────────
  add({
    name: 'opensanctions_search',
    description: 'Search OpenSanctions for sanctioned entities (individuals, companies).',
    params: [{ name: 'q', type: 'string', description: 'Search query (name, entity)', required: true }],
    execute: async (args) => opensanctionsSearch(args.q as string),
  });
  add({
    name: 'opensanctions_entity',
    description: 'Get a specific OpenSanctions entity by ID.',
    params: [{ name: 'id', type: 'string', description: 'Entity ID', required: true }],
    execute: async (args) => opensanctionsEntity(args.id as string),
  });
  add({
    name: 'opensanctions_stats',
    description: 'Get OpenSanctions database statistics.',
    params: [],
    execute: async () => opensanctionsStats(),
  });

  // ── OpenCVE Cloud ────────────────────────────────────────────────
  add({
    name: 'opencve_get_cve',
    description: 'Get an enriched CVE record from OpenCVE Cloud (needs OPENCVE_API_TOKEN).',
    params: [{ name: 'cve_id', type: 'string', description: 'CVE ID, e.g. CVE-2024-3094', required: true }],
    execute: async (args) => {
      if (!env.OPENCVE_API_TOKEN) throw new Error('OPENCVE_API_TOKEN not configured');
      return opencveGetCve(args.cve_id as string, { OPENCVE_API_TOKEN: env.OPENCVE_API_TOKEN });
    },
  });

  // ── OSINT portals ──────────────────────────────────────────────────
  add({
    name: 'osint_list_portals',
    description: 'List OSINT portals (search engines, databases, tools).',
    params: [{ name: 'limit', type: 'number', description: 'Max portals (default 50)', required: false }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadOsintIndex(assets);
      return listPortals(idx, { limit: (args.limit as number) ?? 50 });
    },
  });
  add({
    name: 'osint_get_portal',
    description: 'Get a specific OSINT portal by slug.',
    params: [{ name: 'slug', type: 'string', description: 'Portal slug', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadOsintIndex(assets);
      return getPortal(idx, args.slug as string);
    },
  });

  // ── CTI bookmarks ─────────────────────────────────────────────────
  add({
    name: 'cti_bookmarks_list',
    description: 'List curated CTI bookmarks (links, tools, feeds, frameworks) with live/reference/missing status.',
    params: [
      { name: 'level', type: 'string', description: 'Operational, Tactical, Strategic, or Tools', required: false },
      { name: 'status', type: 'string', description: 'live, reference, or missing', required: false },
      { name: 'keyword', type: 'string', description: 'Search keyword', required: false },
      { name: 'limit', type: 'number', description: 'Max bookmarks (default 50)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadCtiBookmarksIndex(assets);
      return listBookmarks(idx, {
        level: args.level as string | undefined,
        status: args.status as 'live' | 'reference' | 'missing' | undefined,
        keyword: args.keyword as string | undefined,
        limit: (args.limit as number) ?? 50,
      });
    },
  });
  add({
    name: 'cti_bookmarks_get',
    description: 'Get a specific CTI bookmark by slug.',
    params: [{ name: 'slug', type: 'string', description: 'Bookmark slug', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadCtiBookmarksIndex(assets);
      return getBookmark(idx, args.slug as string);
    },
  });

  // ── LOTS + MalAPI ─────────────────────────────────────────────
  add({
    name: 'lots_list',
    description: 'List Living Off Trusted Sites (domains abused for phishing/C2/exfil).',
    params: [
      { name: 'tag', type: 'string', description: 'Phishing, C&C, Download, or Exfiltration', required: false },
      { name: 'keyword', type: 'string', description: 'Search keyword', required: false },
      { name: 'limit', type: 'number', description: 'Max sites (default 50)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadLotsIndex(assets);
      return listLots(idx, {
        tag: args.tag as string | undefined,
        keyword: args.keyword as string | undefined,
        limit: (args.limit as number) ?? 50,
      });
    },
  });
  add({
    name: 'lots_get',
    description: 'Get a specific LOTS site by slug.',
    params: [{ name: 'slug', type: 'string', description: 'Site slug', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadLotsIndex(assets);
      return getLots(idx, args.slug as string);
    },
  });
  add({
    name: 'malapi_list',
    description: 'List Windows APIs abused by attackers (MalAPI.io catalog).',
    params: [
      { name: 'category', type: 'string', description: 'Attack category, e.g. Injection', required: false },
      { name: 'keyword', type: 'string', description: 'Search keyword', required: false },
      { name: 'limit', type: 'number', description: 'Max APIs (default 50)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadMalapiIndex(assets);
      return listMalapi(idx, {
        category: args.category as string | undefined,
        keyword: args.keyword as string | undefined,
        limit: (args.limit as number) ?? 50,
      });
    },
  });
  add({
    name: 'malapi_get',
    description: 'Get a specific Windows API by slug.',
    params: [{ name: 'slug', type: 'string', description: 'API slug', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadMalapiIndex(assets);
      return getMalapi(idx, args.slug as string);
    },
  });

  // ── MITRE CAR + CAPEC ─────────────────────────────────────────
  add({
    name: 'car_list',
    description: 'List MITRE CAR analytics mapped to ATT&CK techniques.',
    params: [
      { name: 'technique', type: 'string', description: 'ATT&CK technique ID, e.g. T1059', required: false },
      { name: 'keyword', type: 'string', description: 'Search keyword', required: false },
      { name: 'limit', type: 'number', description: 'Max analytics (default 50)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadCarIndex(assets);
      return listCar(idx, {
        technique: args.technique as string | undefined,
        keyword: args.keyword as string | undefined,
        limit: (args.limit as number) ?? 50,
      });
    },
  });
  add({
    name: 'car_get',
    description: 'Get a specific CAR analytic by slug.',
    params: [{ name: 'slug', type: 'string', description: 'Analytic slug', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadCarIndex(assets);
      return getCar(idx, args.slug as string);
    },
  });
  add({
    name: 'capec_list',
    description: 'List MITRE CAPEC attack patterns with CWE/ATT&CK links.',
    params: [
      { name: 'cwe', type: 'string', description: 'CWE ID, e.g. CWE-79', required: false },
      { name: 'keyword', type: 'string', description: 'Search keyword', required: false },
      { name: 'limit', type: 'number', description: 'Max patterns (default 50)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadCapecIndex(assets);
      return listCapec(idx, {
        cwe: args.cwe as string | undefined,
        keyword: args.keyword as string | undefined,
        limit: (args.limit as number) ?? 50,
      });
    },
  });
  add({
    name: 'capec_get',
    description: 'Get a specific CAPEC attack pattern by slug.',
    params: [{ name: 'slug', type: 'string', description: 'Pattern slug', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadCapecIndex(assets);
      return getCapec(idx, args.slug as string);
    },
  });

  // ── HijackLibs ────────────────────────────────────────────────
  add({
    name: 'hijacklibs_list',
    description: 'List HijackLibs DLL hijacking candidates (T1574.001).',
    params: [
      {
        name: 'type',
        type: 'string',
        description: 'Sideloading, Phantom, Search Order, Environment Variable',
        required: false,
      },
      { name: 'keyword', type: 'string', description: 'Search keyword', required: false },
      { name: 'limit', type: 'number', description: 'Max DLLs (default 50)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadHijacklibsIndex(assets);
      return listHijacklibs(idx, {
        type: args.type as string | undefined,
        keyword: args.keyword as string | undefined,
        limit: (args.limit as number) ?? 50,
      });
    },
  });
  add({
    name: 'hijacklibs_get',
    description: 'Get a specific HijackLibs DLL by slug.',
    params: [{ name: 'slug', type: 'string', description: 'DLL slug', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadHijacklibsIndex(assets);
      return getHijacklib(idx, args.slug as string);
    },
  });

  // ── VERIS + Engage ────────────────────────────────────────────
  add({
    name: 'veris_list_fields',
    description: 'List VERIS incident-taxonomy fields (actor/action/asset vocabulary).',
    params: [
      { name: 'section', type: 'string', description: 'Taxonomy section, e.g. action', required: false },
      { name: 'keyword', type: 'string', description: 'Search keyword', required: false },
      { name: 'limit', type: 'number', description: 'Max fields (default 50)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadVerisIndex(assets);
      return listVeris(idx, {
        section: args.section as string | undefined,
        keyword: args.keyword as string | undefined,
        limit: (args.limit as number) ?? 50,
      });
    },
  });
  add({
    name: 'veris_get_field',
    description: 'Get a specific VERIS taxonomy field by slug.',
    params: [{ name: 'slug', type: 'string', description: 'Field slug', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadVerisIndex(assets);
      return getVeris(idx, args.slug as string);
    },
  });
  add({
    name: 'engage_list',
    description: 'List MITRE Engage adversary-engagement approaches by goal/phase.',
    params: [
      { name: 'goal', type: 'string', description: 'Goal, e.g. Collect', required: false },
      { name: 'keyword', type: 'string', description: 'Search keyword', required: false },
      { name: 'limit', type: 'number', description: 'Max approaches (default 50)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadEngageIndex(assets);
      return listEngage(idx, {
        goal: args.goal as string | undefined,
        keyword: args.keyword as string | undefined,
        limit: (args.limit as number) ?? 50,
      });
    },
  });
  add({
    name: 'engage_get',
    description: 'Get a specific Engage approach by slug.',
    params: [{ name: 'slug', type: 'string', description: 'Approach slug', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadEngageIndex(assets);
      return getEngage(idx, args.slug as string);
    },
  });

  // ── Tools manifest ────────────────────────────────────────────────
  add({
    name: 'tools_list',
    description: 'List DFIR/CTI tools from the tools manifest.',
    params: [{ name: 'limit', type: 'number', description: 'Max tools (default 50)', required: false }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadToolsIndex(assets);
      return listTools(idx, { limit: (args.limit as number) ?? 50 });
    },
  });
  add({
    name: 'tools_get',
    description: 'Get a specific DFIR/CTI tool by slug.',
    params: [{ name: 'slug', type: 'string', description: 'Tool slug', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getTool(assets, args.slug as string);
    },
  });

  // ── Tor / darknet ──────────────────────────────────────────────────
  add({
    name: 'tor_status',
    description: 'Check Tor network status (is the Tor network up, how many relays).',
    params: [],
    execute: async () => torStatus(),
  });
  add({
    name: 'tor_fetch_onion',
    description: 'Fetch raw HTML from a .onion URL via tor2web gateway. Returns page HTML and status code.',
    params: [{ name: 'url', type: 'string', description: 'Full .onion URL', required: true }],
    execute: async (args) => torFetchOnion(args.url as string),
  });
  add({
    name: 'tor_scrape_onion',
    description: 'Scrape a .onion page: extract title, links, text, and metadata.',
    params: [{ name: 'url', type: 'string', description: 'Full .onion URL', required: true }],
    execute: async (args) => torScrapeOnion(args.url as string),
  });
  add({
    name: 'tor_search_onion',
    description: 'Search for .onion sites via Ahmia search engine.',
    params: [{ name: 'query', type: 'string', description: 'Search query', required: true }],
    execute: async (args) => torSearchOnion(args.query as string),
  });
  add({
    name: 'tor_exit_nodes',
    description: 'List current Tor exit nodes (IPs).',
    params: [{ name: 'limit', type: 'number', description: 'Max nodes (default 100)', required: false }],
    execute: async (args) => torExitNodes((args.limit as number) ?? 100),
  });
  add({
    name: 'tor_exit_check',
    description: 'Check if an IP is a Tor exit node.',
    params: [{ name: 'ip', type: 'string', description: 'IP address', required: true }],
    execute: async (args) => torExitCheck(args.ip as string),
  });

  // ── Stats tools ───────────────────────────────────────────────────
  add({
    name: 'etda_stats',
    description: 'Get ETDA threat actor database statistics.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadActorIndex(assets);
      return idx.counts;
    },
  });
  add({
    name: 'sigbase_stats',
    description: 'Get SigBase (Sigma rules + IOC database) statistics.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadSigBaseIndex(assets);
      return idx.counts;
    },
  });
  add({
    name: 'bw_stats',
    description: 'Get BreachWatch database statistics.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadBwIndex(assets);
      return idx.counts;
    },
  });
  add({
    name: 'campaigns_stats',
    description: 'Get campaigns database statistics.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadCampaignsIndex(assets);
      return { count: idx.count };
    },
  });
  add({
    name: 'reports_stats',
    description: 'Get reports database statistics.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadReportsIndex(assets);
      return { count: idx.count };
    },
  });
  add({
    name: 'db_stats',
    description: 'Get daily briefs database statistics.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadDbIndex(assets);
      return idx.counts;
    },
  });
  add({
    name: 'ai_threats_stats',
    description: 'Get AI threats database statistics.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadAiThreatsIndex(assets);
      return idx.counts;
    },
  });
  add({
    name: 'wdtb_stats',
    description: 'Get Webamon DTB statistics.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadWdtbIndex(assets);
      return idx.counts;
    },
  });
  add({
    name: 'pcm_stats',
    description: 'Get PCMedicalist statistics.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadPcmIndex(assets);
      return idx.counts;
    },
  });
  add({
    name: 'oss_feeds_stats',
    description: 'Get OSS feeds statistics.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadOssFeedsIndex(assets);
      return idx.counts;
    },
  });
  add({
    name: 'osint_stats',
    description: 'Get OSINT portals statistics.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadOsintIndex(assets);
      return { count: idx.count };
    },
  });

  // ── ETDA sectors + aptmap ──────────────────────────────────────────
  add({
    name: 'etda_list_sectors',
    description: 'List ETDA threat actor sectors.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadActorIndex(assets);
      return idx.actorIndex ? [] : [];
    },
  });

  // ── BreachWatch groups ─────────────────────────────────────────────
  add({
    name: 'bw_list_groups',
    description: 'List BreachWatch leak groups.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadBwIndex(assets);
      return idx.groups ?? [];
    },
  });

  // ── SigBase get by slug ───────────────────────────────────────────
  add({
    name: 'sigbase_get_rule',
    description: 'Get a specific Sigma rule by slug.',
    params: [{ name: 'slug', type: 'string', description: 'Rule slug', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getSigBaseYara(assets, args.slug as string);
    },
  });
  add({
    name: 'sigbase_get_ioc',
    description: 'Get a specific SigBase IOC entry by slug.',
    params: [{ name: 'slug', type: 'string', description: 'IOC slug', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getSigBaseIoc(assets, args.slug as string);
    },
  });

  // ── WinReg stats + categories ──────────────────────────────────────
  add({
    name: 'winreg_list_categories',
    description: 'List Windows Registry forensic artifact categories.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadWinRegIndex(assets);
      return idx.categories ?? [];
    },
  });
  add({
    name: 'winreg_stats',
    description: 'Get Windows Registry forensic artifact database statistics.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadWinRegIndex(assets);
      return idx.counts;
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  CAIRN — Cisco-Talos cognitive artifact intel (cairn_*)
  //  Tiered YARA rules (T1/T2/T3) + edge scan engine. No binary needed.
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'cairn_list_rules',
    description:
      'List CAIRN cognitive-artifact detection rules (26 total: 9 T1 primitive, 8 T2 behavioral, 9 T3 family attribution). Filter by tier, family, or keyword.',
    params: [
      { name: 'tier', type: 'string', description: 'T1, T2, or T3', required: false },
      { name: 'family', type: 'string', description: 'Attributed family, e.g. PromptLock', required: false },
      {
        name: 'keyword',
        type: 'string',
        description: 'Substring match against name / class / description',
        required: false,
      },
      { name: 'limit', type: 'number', description: 'Max rules (default 50, max 26)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadCairnIndex(assets);
      return {
        total: idx.counts.rules,
        rules: listCairnRules(idx, {
          tier: args.tier as string | undefined,
          family: args.family as string | undefined,
          keyword: args.keyword as string | undefined,
          limit: (args.limit as number) ?? 50,
        }),
      };
    },
  });

  add({
    name: 'cairn_get_rule',
    description:
      'Return the full CAIRN rule body: strings, condition, confidence, artifact class, family, reference. Use cairn_list_rules first to discover names.',
    params: [{ name: 'name', type: 'string', description: 'Rule name', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getCairnRule(assets, args.name as string);
    },
  });

  add({
    name: 'cairn_scan_text',
    description:
      'Run CAIRN tiered rules over VT-metadata scan text (AV labels, PE strings, sandbox IOCs). Returns T1/T2/T3 matches with family attribution first. Pure local matching.',
    params: [
      { name: 'text', type: 'string', description: 'Scan text (up to 200KB)', required: true },
      { name: 'tier', type: 'string', description: 'Only evaluate T1, T2, or T3', required: false },
      { name: 'rule', type: 'string', description: 'Only evaluate a single rule', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadCairnIndex(assets);
      const tier = args.tier as string | undefined;
      const rule = args.rule as string | undefined;
      let names = idx.rules.map((r) => r.name);
      if (rule) names = names.filter((n) => n.toLowerCase() === (rule as string).toLowerCase());
      if (tier) names = names.filter((n) => idx.rules.find((r) => r.name === n)?.tier === tier);
      const full = (await Promise.all(names.map((n) => getCairnRule(assets, n)))).filter((r) => r !== null);
      return { rulesEvaluated: full.length, matches: scanCairnText(full, args.text as string) };
    },
  });

  add({
    name: 'cairn_list_families',
    description:
      'List the 10 published CAIRN AI-malware families with platform and archetype. Filter by archetype (A0–A11) or keyword.',
    params: [
      { name: 'archetype', type: 'string', description: 'e.g. A1', required: false },
      { name: 'keyword', type: 'string', description: 'Substring match', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return listCairnFamilies(assets, {
        archetype: args.archetype as string | undefined,
        keyword: args.keyword as string | undefined,
      });
    },
  });

  add({
    name: 'cairn_get_family',
    description:
      'Return the full CAIRN family report (summary + markdown body). Use cairn_list_families first to discover slugs.',
    params: [{ name: 'slug', type: 'string', description: 'Family slug, e.g. promptlock', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getCairnFamily(assets, args.slug as string);
    },
  });

  add({
    name: 'cairn_list_filters',
    description:
      'List the 27 CAIRN VirusTotal acquisition channels with queries and min detections. Filter by category or keyword.',
    params: [
      {
        name: 'category',
        type: 'string',
        description: 'discovery, prompt, agentic, runtime, api, evasion, offensive, script, hunt',
        required: false,
      },
      { name: 'keyword', type: 'string', description: 'Substring match', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const data = await loadCairnFilters(assets);
      return {
        total: data.total,
        enabled: data.enabled,
        filters: filterCairnFilters(data, {
          category: args.category as string | undefined,
          keyword: args.keyword as string | undefined,
        }),
      };
    },
  });

  add({
    name: 'cairn_stats',
    description: 'CAIRN manifest stats: rule counts by tier, filter/family/archetype counts, cache ratios.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadCairnIndex(assets);
      return { counts: idx.counts, cache: cairnCacheStats() };
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  ORCA — AI Incident Archive (orca_*)
  //  Open database of real-world AI agent incidents (CC BY 4.0).
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'orca_list_incidents',
    description:
      'List AI agent security incidents from the ORCA AI Incident Archive (417 records, 2024-12 → 2026-11, CC BY 4.0). Filter by kind (incident/vulnerability/research/report/policy), severity, attack type (e.g. SUPPLY/WEAPON/MCP/IPI), real_harm (confirmed victim), region, month, landmark, or keyword. kind=policy/report rows are informational moves, not incidents.',
    params: [
      {
        name: 'kind',
        type: 'enum',
        description: 'incident, vulnerability, research, report, policy',
        required: false,
        enum: ['incident', 'vulnerability', 'research', 'report', 'policy'],
      },
      {
        name: 'severity',
        type: 'enum',
        description: 'critical, high, medium, low, info',
        required: false,
        enum: ['critical', 'high', 'medium', 'low', 'info'],
      },
      {
        name: 'type',
        type: 'string',
        description: 'Attack type code, e.g. SUPPLY, WEAPON, MCP, IPI, CRED',
        required: false,
      },
      {
        name: 'harm',
        type: 'string',
        description: 'real_harm filter: true, false, or null (policy/report)',
        required: false,
      },
      { name: 'region', type: 'string', description: 'e.g. GLOBAL, US, EU, CN', required: false },
      { name: 'month', type: 'string', description: 'YYYY-MM', required: false },
      { name: 'landmark', type: 'boolean', description: 'Only landmark entries', required: false },
      { name: 'keyword', type: 'string', description: 'Substring match against title/types/regions', required: false },
      { name: 'limit', type: 'number', description: 'Max rows (default 30, max 200)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadOrcaIndex(assets);
      const harmRaw = args.harm as string | undefined;
      const realHarm =
        harmRaw === undefined || harmRaw === ''
          ? undefined
          : harmRaw === 'null'
            ? null
            : harmRaw === 'true'
              ? true
              : harmRaw === 'false'
                ? false
                : undefined;
      return {
        total: idx.counts.records,
        upstreamVersion: idx.upstreamVersion,
        incidents: filterOrcaIncidents(idx.incidents, {
          kind: args.kind as string | undefined,
          severity: args.severity as string | undefined,
          type: args.type as string | undefined,
          realHarm,
          region: args.region as string | undefined,
          month: args.month as string | undefined,
          landmark: args.landmark as boolean | undefined,
          keyword: args.keyword as string | undefined,
          limit: Math.min((args.limit as number) ?? 30, 200),
        }),
      };
    },
  });

  add({
    name: 'orca_get_incident',
    description:
      'Return the full ORCA incident record: summary, confirmed sources with URLs, dates, severity, real_harm, ai_involvement and a deep link to the upstream Markdown record. Use orca_list_incidents first to discover ids.',
    params: [
      {
        name: 'id',
        type: 'string',
        description: 'Record id, e.g. 2026-07-09-openai-agents-breach-huggingface',
        required: true,
      },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getOrcaIncident(assets, args.id as string);
    },
  });

  add({
    name: 'orca_stats',
    description:
      'ORCA archive stats: counts by severity/kind/type/region/real_harm, monthly volume, source totals, cache state.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadOrcaIndex(assets);
      const stats = await loadOrcaStats(assets);
      return { upstreamVersion: idx.upstreamVersion, stats: stats ?? idx.stats, cache: orcaCacheStats() };
    },
  });

  add({
    name: 'orca_recent_activity',
    description:
      'Recent upstream ORCA commits (record sweeps, corrections) plus last commit date and the upstream web page URLs. The manifest rebuilds weekly, so new pushes surface here.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadOrcaIndex(assets);
      const commits = await loadOrcaCommits(assets);
      return {
        lastCommit: idx.lastCommit,
        webPages: idx.webPages,
        commits: commits?.commits ?? idx.recentCommits ?? [],
      };
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  HI / OH / KP — replicated public-site data (metadata + links only)
  //  hackingincidents.ai, offsecharnesses.ai, kitploit.com/en
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'hi_list_incidents',
    description:
      'List AI-assisted cyberattacks from hackingincidents.ai (286 graded reports, Jan 2023 → Nov 2026). Filter by grade (confirmed/strong/suspected), autonomy, AI role, year or keyword. Counts are published reports, not all attacks.',
    params: [
      { name: 'confidence', type: 'string', description: 'confirmed, strong or suspected', required: false },
      { name: 'autonomy', type: 'string', description: 'assist, semi-autonomous, autonomous', required: false },
      { name: 'role', type: 'string', description: 'AI role, e.g. recon or deepfake', required: false },
      { name: 'year', type: 'string', description: 'Year, e.g. 2026', required: false },
      { name: 'keyword', type: 'string', description: 'Title/actor/target/role substring', required: false },
      { name: 'limit', type: 'number', description: 'Max rows (default 30)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadHiIndex(assets);
      return {
        total: idx.counts.records,
        source: idx.source,
        incidents: filterHiIncidents(idx.incidents, {
          confidence: args.confidence as string | undefined,
          autonomy: args.autonomy as string | undefined,
          role: args.role as string | undefined,
          year: args.year as string | undefined,
          keyword: args.keyword as string | undefined,
          limit: Math.min((args.limit as number) ?? 30, 200),
        }),
      };
    },
  });

  add({
    name: 'hi_get_incident',
    description:
      'Return a full hackingincidents.ai record: summary, grade rationale, outcome, enrichment and primary sources with URLs. Use hi_list_incidents first to find ids.',
    params: [{ name: 'id', type: 'string', description: 'Incident id', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const body = await getHiIncident(assets, String(args.id ?? ''));
      return body ?? { error: 'incident_not_found', id: args.id };
    },
  });

  add({
    name: 'hi_stats',
    description:
      'hackingincidents.ai ledger stats: grade/year/autonomy/role/sector/country counts, source totals and cache state.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadHiIndex(assets);
      const stats = await loadHiStats(assets);
      return {
        source: idx.source,
        sourceUrl: idx.sourceUrl,
        counts: idx.counts,
        stats: stats ?? idx.stats,
        cache: hiCacheStats(),
      };
    },
  });

  add({
    name: 'oh_list_harnesses',
    description:
      'List open-source offensive-AI harnesses from offsecharnesses.ai (154 tracked, 14 in real attacks). Filter by table, tier, use tag, actor or keyword.',
    params: [
      { name: 'table', type: 'string', description: 'evidence or field', required: false },
      { name: 'tier', type: 'string', description: 'confirmed, observed, no attack on record', required: false },
      {
        name: 'useTag',
        type: 'string',
        description: 'recon, scan, vuln, exploit, exploitdev, postex, research',
        required: false,
      },
      { name: 'actor', type: 'string', description: 'Named actor', required: false },
      { name: 'keyword', type: 'string', description: 'Name/description/actor substring', required: false },
      { name: 'limit', type: 'number', description: 'Max rows (default 30)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadOhIndex(assets);
      return {
        total: idx.counts.tracked,
        harnesses: filterOhHarnesses(idx.harnesses, {
          table: args.table as string | undefined,
          tier: args.tier as string | undefined,
          useTag: args.useTag as string | undefined,
          actor: args.actor as string | undefined,
          keyword: args.keyword as string | undefined,
          limit: Math.min((args.limit as number) ?? 30, 200),
        }),
      };
    },
  });

  add({
    name: 'oh_get_harness',
    description:
      'Return a full offsecharnesses.ai harness record: tier, actors, what it did, key figure, every use tag with its source quote, linked incidents and deep links.',
    params: [{ name: 'slug', type: 'string', description: 'Harness slug, e.g. artex or cairn', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const body = await getOhHarness(assets, String(args.slug ?? ''));
      return body ?? { error: 'harness_not_found', slug: args.slug };
    },
  });

  add({
    name: 'oh_sources',
    description: 'Primary reports behind the Offsec Harness Index: publishers, dates, titles and URLs.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const body = await loadOhSideFile<{ sources: unknown[] }>(assets, 'sources');
      return { count: body?.sources.length ?? 0, sources: body?.sources ?? [], cache: ohCacheStats() };
    },
  });

  add({
    name: 'kp_list_tools',
    description:
      'List newest security tools from kitploit.com/en, mirrored from HTML only (upstream /api/ is disallowed by robots.txt). Filter by category, provider or keyword.',
    params: [
      { name: 'category', type: 'string', description: 'Category label', required: false },
      { name: 'provider', type: 'string', description: 'GitHub or GitLab', required: false },
      { name: 'keyword', type: 'string', description: 'Title/description/repo substring', required: false },
      { name: 'limit', type: 'number', description: 'Max rows (default 30)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadKpIndex(assets);
      return {
        total: idx.counts.tools,
        robots: idx.robots,
        tools: filterKpTools(idx.tools, {
          category: args.category as string | undefined,
          provider: args.provider as string | undefined,
          keyword: args.keyword as string | undefined,
          limit: Math.min((args.limit as number) ?? 30, 100),
        }),
      };
    },
  });

  add({
    name: 'kp_list_exploits',
    description:
      'List newest CVE exploit evidence cards from kitploit.com/en with CVSS, EPSS and exploit counts. Metadata only — no exploit code is stored.',
    params: [
      { name: 'severity', type: 'string', description: 'CVSS severity, e.g. critical', required: false },
      { name: 'keyword', type: 'string', description: 'CVE id or title substring', required: false },
      { name: 'limit', type: 'number', description: 'Max rows (default 30)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadKpIndex(assets);
      return {
        total: idx.counts.exploits,
        exploits: filterKpExploits(idx.exploits, {
          severity: args.severity as string | undefined,
          keyword: args.keyword as string | undefined,
          limit: Math.min((args.limit as number) ?? 30, 100),
        }),
      };
    },
  });

  add({
    name: 'kp_get_feed',
    description: 'Return a full Kitploit RSS feed mirrored locally: updates (50), exploits (100) or blog.',
    params: [{ name: 'feed', type: 'string', description: 'updates, exploits or blog', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const name = String(args.feed ?? '');
      const items = await getKpFeed(assets, name);
      return items
        ? { source: 'kitploit.com', feed: name, count: items.length, items }
        : { error: 'feed_not_found', feed: name };
    },
  });

  add({
    name: 'kp_stats',
    description:
      'Kitploit mirror stats: listed tools/exploits, feed counts, provider/category/severity breakdowns and cache state.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadKpIndex(assets);
      return {
        source: idx.source,
        sourceUrl: idx.sourceUrl,
        robots: idx.robots,
        counts: idx.counts,
        stats: idx.stats,
        cache: kpCacheStats(),
      };
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  ThreatFeed (tf_*) — MIT-licensed public feed catalog.
  // ══════════════════════════════════════════════════════════════════════
  add({
    name: 'tf_list_feeds',
    description:
      'List security RSS feeds from jozeta/ThreatFeed (181 feeds, 15 categories, MIT). Filter by category, keyword or enabled state. Metadata and upstream links only.',
    params: [
      { name: 'category', type: 'string', description: 'Category name, e.g. Vulnerabilities', required: false },
      { name: 'q', type: 'string', description: 'Keyword across name, id and tags', required: false },
      { name: 'enabled', type: 'boolean', description: 'Filter enabled/retired feeds', required: false },
      { name: 'limit', type: 'number', description: 'Max feeds (default 100)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadThreatFeedIndex(assets);
      return {
        total: idx.counts.feeds,
        feeds: filterThreatFeeds(idx, {
          category: args.category as string | undefined,
          q: args.q as string | undefined,
          enabled: args.enabled as boolean | undefined,
          limit: (args.limit as number) ?? 100,
        }),
      };
    },
  });

  add({
    name: 'tf_stats',
    description: 'Counts for the ThreatFeed catalog: feeds, categories, enabled and retired.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadThreatFeedIndex(assets);
      return { counts: idx.counts, categories: idx.categories };
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  Recon sources (rs_*) — 12 external recon/OSINT/AI-security surfaces.
  // ══════════════════════════════════════════════════════════════════════
  add({
    name: 'rs_list_sources',
    description:
      'List the 12 integrated external recon sources (CC0 asset discovery, ArtexPot, AI honeypot feed, offensive.agency + ScanMalware live APIs, Offensive AI Intel, ARTEX.sh, MaxIntel, OSINT.link, vulnlookup.ndaal, aitmpl, HackLLM) with kind, access mode and licence. Filter by kind/access/keyword.',
    params: [
      { name: 'kind', type: 'string', description: 'repo | site | api | feed | directory', required: false },
      { name: 'access', type: 'string', description: 'mirror | live | feed | deep-link', required: false },
      { name: 'q', type: 'string', description: 'Keyword across name, summary and tags', required: false },
      { name: 'limit', type: 'number', description: 'Max sources (default 50)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadReconSourcesIndex(assets);
      return {
        total: idx.counts.sources,
        sources: filterReconSources(idx, {
          kind: args.kind as string | undefined,
          access: args.access as string | undefined,
          q: args.q as string | undefined,
          limit: (args.limit as number) ?? 50,
        }),
      };
    },
  });

  add({
    name: 'rs_get_source',
    description:
      'One recon source by id with its mirrored section (asset-discovery entries, honeypot detections, API endpoint catalogs, dashboard slugs, article metadata).',
    params: [{ name: 'id', type: 'string', description: 'Source id, e.g. offensive-agency', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadReconSourcesIndex(assets);
      const source = getReconSource(idx, String(args.id ?? ''));
      if (!source) return { error: 'source_not_found' };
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
      return { source, section };
    },
  });

  add({
    name: 'rs_list_asset_discovery',
    description: 'Search the CC0 Awesome Asset Discovery mirror (~89 tools, 13 categories) by category or keyword.',
    params: [
      { name: 'category', type: 'string', description: 'Category name', required: false },
      { name: 'q', type: 'string', description: 'Keyword', required: false },
      { name: 'limit', type: 'number', description: 'Max entries (default 100)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadReconSourcesIndex(assets);
      return {
        total: idx.counts.assetDiscoveryEntries,
        entries: filterNamedLinks(idx.assetDiscovery.entries, {
          category: args.category as string | undefined,
          q: args.q as string | undefined,
          limit: (args.limit as number) ?? 100,
        }),
      };
    },
  });

  add({
    name: 'rs_recent_detections',
    description: 'Recent AI-honeypot detections (reworr Atom feed): caught AI agents with date and one-line summary.',
    params: [{ name: 'limit', type: 'number', description: 'Max detections (default 20)', required: false }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadReconSourcesIndex(assets);
      return { detections: idx.aiHoneypot.detections.slice(0, (args.limit as number) ?? 20) };
    },
  });

  add({
    name: 'rs_stats',
    description: 'Counts for the recon-sources vertical.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadReconSourcesIndex(assets);
      return { counts: idx.counts, generatedAt: idx.generatedAt };
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  Vulnology (vulnology_*) — metadata-only Lean 4 CWE mirror.
  // ══════════════════════════════════════════════════════════════════════
  add({
    name: 'vulnology_list_weaknesses',
    description:
      'List CWE weaknesses from the Vulnology Lean 4 formalisation mirror. Filter by keyword, abstraction, status or formalized flag.',
    params: [
      { name: 'q', type: 'string', description: 'CWE id or weakness name keyword', required: false },
      { name: 'abstraction', type: 'string', description: 'Base | Variant | Composite', required: false },
      { name: 'status', type: 'string', description: 'Stable | Draft | Deprecated', required: false },
      { name: 'formalized', type: 'boolean', description: 'Only formally defined weaknesses', required: false },
      { name: 'limit', type: 'number', description: 'Max rows (default 100)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadVulnologyIndex(assets);
      const weaknesses = filterVulnologyWeaknesses(idx, {
        q: args.q as string | undefined,
        abstraction: args.abstraction as string | undefined,
        status: args.status as string | undefined,
        formalized: args.formalized as boolean | undefined,
        limit: (args.limit as number) ?? 100,
      });
      return { total: idx.weaknessIndex.length, returned: weaknesses.length, weaknesses };
    },
  });

  add({
    name: 'vulnology_get_weakness',
    description:
      'Metadata for one formalized CWE weakness: clause kinds, theorem identifiers, boundary count and upstream links. No Lean source or prose.',
    params: [{ name: 'id', type: 'string', description: 'CWE id (CWE-284 or 284)', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadVulnologyIndex(assets);
      const weakness = getVulnologyWeaknessFromIndex(idx, String(args.id ?? ''));
      return weakness ? { weakness, licence: idx.upstream.licence } : { error: 'weakness_not_found', id: args.id };
    },
  });

  add({
    name: 'vulnology_stats',
    description: 'Corpus and cache stats for the Vulnology mirror.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadVulnologyIndex(assets);
      return { counts: idx.counts, upstream: idx.upstream, cache: vulnologyCacheStats() };
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  ARTEX Intel (artex_intel_*) — MIT IOC feed from intel-sauron-ai/artex_intel.
  // ══════════════════════════════════════════════════════════════════════
  add({
    name: 'artex_intel_search',
    description:
      'Search the ARTEX Intel IOC feed (intel-sauron-ai/artex_intel, MIT): 3,500+ exact indicators from public ARTEX reporting. A match is a lead for investigation, not a blocklist verdict.',
    params: [
      { name: 'q', type: 'string', description: 'Indicator, context, technique or source keyword', required: false },
      { name: 'type', type: 'string', description: 'ipv4 | ipv6 | domain | md5 | sha1 | sha256 | user_agent | app_id', required: false },
      { name: 'priority', type: 'string', description: 'P1 | P2 | P3', required: false },
      { name: 'source', type: 'string', description: 'Source id from the register (e.g. SIG, TAL, RL)', required: false },
      { name: 'attack', type: 'string', description: 'ATT&CK technique id or prefix (e.g. T1071)', required: false },
      { name: 'limit', type: 'number', description: 'Max rows (default 100)', required: false },
      { name: 'offset', type: 'number', description: 'Row offset', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const rows = await loadArtexIntelIocs(assets);
      const iocs = filterArtexIntelIocs(rows, {
        q: args.q as string | undefined,
        type: args.type as string | undefined,
        priority: args.priority as string | undefined,
        source: args.source as string | undefined,
        attack: args.attack as string | undefined,
        limit: (args.limit as number) ?? 100,
        offset: (args.offset as number) ?? 0,
      });
      const idx = await loadArtexIntelIndex(assets);
      return {
        total: rows.length,
        returned: iocs.length,
        caveat: idx?.upstream.caveat ?? 'A match is a lead for investigation, not a blocklist verdict.',
        iocs,
      };
    },
  });

  add({
    name: 'artex_intel_lookup',
    description: 'Exact-value lookup in the ARTEX Intel IOC feed. Returns matching indicator rows with priority, context, ATT&CK techniques and source citations.',
    params: [{ name: 'value', type: 'string', description: 'Exact indicator value', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const rows = await loadArtexIntelIocs(assets);
      const matches = lookupArtexIntelIndicator(rows, String(args.value ?? ''));
      const idx = await loadArtexIntelIndex(assets);
      return {
        value: args.value,
        match: matches.length > 0,
        count: matches.length,
        caveat: idx?.upstream.caveat ?? 'A match is a lead for investigation, not a blocklist verdict.',
        matches,
      };
    },
  });

  add({
    name: 'artex_intel_stats',
    description: 'Corpus stats for the ARTEX Intel IOC feed: counts by type, priority and source, ATT&CK techniques, coverage snapshot, source register and upstream licence facts.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadArtexIntelIndex(assets);
      if (!idx) return { error: 'manifest_unavailable' };
      return { stats: idx.stats, coverage: idx.coverage, upstream: idx.upstream, cache: artexIntelCacheStats() };
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  AdversaryGraph / 1200km (ag_*) — metadata-only reference mirror.
  // ══════════════════════════════════════════════════════════════════════
  add({
    name: 'ag_profile',
    description:
      'Metadata-only profile of AdversaryGraph, Threat Matrix and the 1200km CTI research site: versions, licence, capabilities and canonical links.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadAdversaryGraphIndex(assets);
      if (!idx) return { error: 'manifest_unavailable' };
      return {
        site: idx.site,
        adversarygraph: idx.adversarygraph,
        threatMatrix: idx.threatMatrix,
        portfolio: idx.portfolio,
        upstream: idx.upstream,
      };
    },
  });

  add({
    name: 'ag_research',
    description: 'List or search the 1200km CTI research index: research cards, guides, docs and repos. Metadata and deep links only.',
    params: [
      { name: 'kind', type: 'string', description: 'research | guides | docs | repos (default research)', required: false },
      { name: 'q', type: 'string', description: 'Keyword filter', required: false },
      { name: 'section', type: 'string', description: 'Guide section (guides only)', required: false },
      { name: 'limit', type: 'number', description: 'Max rows (default 50)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadAdversaryGraphIndex(assets);
      if (!idx) return { error: 'manifest_unavailable' };
      const max = (args.limit as number) ?? 50;
      const kind = String(args.kind ?? 'research').toLowerCase();
      if (kind === 'guides') {
        const rows = filterAdversaryGraphGuides(idx, {
          section: args.section as string | undefined,
          q: args.q as string | undefined,
        }).slice(0, max);
        return { kind: 'guides', total: idx.guides.length, returned: rows.length, rows };
      }
      if (kind === 'docs' || kind === 'repos') {
        const src = kind === 'docs' ? idx.docs : idx.repos;
        const rows = src.slice(0, max);
        return { kind, total: src.length, returned: rows.length, rows };
      }
      const rows = filterAdversaryGraphResearch(idx, args.q as string | undefined).slice(0, max);
      return { kind: 'research', total: idx.research.length, returned: rows.length, rows };
    },
  });

  add({
    name: 'ag_stats',
    description: 'Counts and cache stats for the 1200km / AdversaryGraph metadata mirror plus the licence boundary.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadAdversaryGraphIndex(assets);
      if (!idx) return { error: 'manifest_unavailable' };
      return {
        counts: idx.counts,
        latestRelease: idx.adversarygraph.latestRelease,
        generatedAt: idx.generatedAt,
        licenceBoundary: idx.upstream.siteLicense,
        cache: adversaryGraphCacheStats(),
      };
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  Darkus (darkus_*) — clear-web Ahmia reads; onion engines deep-link.
  // ══════════════════════════════════════════════════════════════════════
  add({
    name: 'darkus_engines',
    description:
      'Catalog of the four Darkus search engines, the Ahmia MD5 banned-list endpoint and supported commands. Onion engines require a local Tor circuit.',
    params: [],
    execute: async () => ({
      engines: DARKUS_ENGINES,
      blacklist: DARKUS_BLACKLIST,
      commands: DARKUS_COMMANDS,
      stats: darkusStats(),
    }),
  });

  add({
    name: 'darkus_search',
    description:
      'Search Ahmia’s public clear-web index for onion links. Onion engines return a liveOnly deep link rather than fetching.',
    params: [
      { name: 'engine', type: 'string', description: 'ahmia | ahmia-onion | torch | notevil', required: true },
      { name: 'query', type: 'string', description: 'Search term', required: true },
      { name: 'days', type: 'string', description: 'Ahmia window 1 | 7 | 30 | all', required: false },
    ],
    execute: async (args) => {
      const engine = String(args.engine ?? '');
      const query = String(args.query ?? '');
      const definition = DARKUS_ENGINES.find((e) => e.id === engine);
      if (!definition) return { error: 'unknown_engine', engine };
      const url = searchUrlFor(engine, query, String(args.days ?? '7'));
      if (!url) {
        return {
          engine,
          liveOnly: true,
          reason: definition.note ?? 'Requires a local Tor SOCKS circuit; Workers cannot egress via Tor.',
          deepLink: definition.searchTemplate
            .replace('{q}', encodeURIComponent(query))
            .replace('{d}', String(args.days ?? '7')),
        };
      }
      try {
        const res = await fetch(url, {
          headers: { 'User-Agent': 'pranithjain-darkus-bridge/1.0', Accept: 'text/html' },
          signal: AbortSignal.timeout(10_000),
        });
        if (!res.ok) return { error: 'upstream_error', status: res.status };
        const results = parseEngineResults(engine, await res.text()).slice(0, 100);
        return { engine, query, count: results.length, results };
      } catch (e) {
        return { error: e instanceof Error && e.name === 'AbortError' ? 'upstream_timeout' : 'upstream_unreachable' };
      }
    },
  });

  add({
    name: 'darkus_blacklist',
    description:
      'Check a URL’s MD5 against Ahmia’s public banned list. A hit is a reputation signal, not a safety verdict; an unavailable upstream is reported as unknown.',
    params: [{ name: 'url', type: 'string', description: 'URL to check', required: true }],
    execute: async (args) => {
      const url = String(args.url ?? '');
      const hash = md5Hex(url);
      try {
        const res = await fetch(DARKUS_BLACKLIST.clearnet, {
          headers: { 'User-Agent': 'pranithjain-darkus-bridge/1.0', Accept: 'text/plain' },
          signal: AbortSignal.timeout(10_000),
        });
        if (!res.ok) return { url, hash, listed: null, unavailable: true, status: res.status };
        return { url, hash, listed: isBanned(await res.text(), hash), note: DARKUS_BLACKLIST.note };
      } catch (e) {
        return { url, hash, listed: null, unavailable: true, reason: e instanceof Error ? e.message : 'fetch failed' };
      }
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  OWASP GenAI Threat Intelligence Initiative (ai_cti_*).
  // ══════════════════════════════════════════════════════════════════════
  add({
    name: 'ai_cti_list_actors',
    description:
      'List AI-threat actors from the OWASP GenAI Threat Intelligence Initiative STIX feed (162 actors). Category A = using AI to attack; Category B = attacking AI systems.',
    params: [
      { name: 'category', type: 'string', description: 'A or B', required: false },
      { name: 'q', type: 'string', description: 'Name or STIX id keyword', required: false },
      { name: 'limit', type: 'number', description: 'Max actors (default 100)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadAiCtiIndex(assets);
      return {
        total: idx.counts.actors,
        actors: filterAiCtiRows(idx.actors, {
          category: args.category as string | undefined,
          q: args.q as string | undefined,
          limit: (args.limit as number) ?? 100,
        }),
      };
    },
  });

  add({
    name: 'ai_cti_stats',
    description:
      'Counts for the OWASP GenAI STIX mirror: objects, actors, techniques, indicators, relationships and category split.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadAiCtiIndex(assets);
      return { counts: idx.counts, generatedAt: idx.generatedAt };
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  PRTF (prtf_*) — Physical Red Team Framework, CC BY 4.0.
  // ══════════════════════════════════════════════════════════════════════
  add({
    name: 'prtf_list_techniques',
    description:
      'List 108 PRTF physical red-team techniques across 9 tactics (reconnaissance, evasion, bypass, wireless, social engineering, implants, exfiltration, persistence). Filter by tactic or keyword. CC BY 4.0 with attribution.',
    params: [
      { name: 'tactic', type: 'string', description: 'Tactic id or name', required: false },
      { name: 'q', type: 'string', description: 'Keyword across id, name and summary', required: false },
      { name: 'limit', type: 'number', description: 'Max techniques (default 100)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadPrtfIndex(assets);
      return {
        total: idx.counts.techniques,
        techniques: filterPrtfTechniques(idx, {
          tactic: args.tactic as string | undefined,
          q: args.q as string | undefined,
          limit: (args.limit as number) ?? 100,
        }),
      };
    },
  });

  add({
    name: 'prtf_get_technique',
    description:
      'Return one PRTF technique with full description, tools, related chain and blue-team detection/countermeasure notes.',
    params: [{ name: 'id', type: 'string', description: 'Technique id, e.g. PRTF-1.01', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getPrtfTechnique(assets, args.id as string);
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  BlueTeam-Tools (btt_*) — metadata-only blue-team catalog.
  //  No upstream licence: names, one-line summaries and links only.
  // ══════════════════════════════════════════════════════════════════════
  add({
    name: 'btt_list_tools',
    description:
      'List 75 blue-team tools across 13 categories from A-poc/BlueTeam-Tools (threat hunting, network discovery, security monitoring, forensics, incident response). Filter by category or keyword. Metadata only with deep links upstream.',
    params: [
      { name: 'category', type: 'string', description: 'Category name or slug', required: false },
      { name: 'q', type: 'string', description: 'Keyword across name, summary and category', required: false },
      { name: 'linked', type: 'boolean', description: 'Only tools with a public destination URL', required: false },
      { name: 'limit', type: 'number', description: 'Max tools (default 100)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadBttIndex(assets);
      return {
        total: idx.counts.tools,
        categories: idx.counts.categories,
        tools: filterBttTools(idx, {
          category: args.category as string | undefined,
          q: args.q as string | undefined,
          linked: args.linked as boolean | undefined,
          limit: (args.limit as number) ?? 100,
        }),
      };
    },
  });

  add({
    name: 'btt_stats',
    description: 'Counts by category for the BlueTeam-Tools metadata mirror.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadBttIndex(assets);
      return { counts: idx.counts, categories: idx.categories, cache: bttCacheStats() };
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  MMD — MalwareMustDie shared codes & tools (mmd_*)
  //  Open-share malware-analysis toolkit catalog (public share).
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'mmd_list_tools',
    description:
      'List tools & scripts from the MalwareMustDie (MMD) shared codes repository (228 files across Python/Bash/Perl/C/radare2/…). Filter by category (language directory), kind (script/source/doc/webtool/binary), file extension, or keyword. Every entry deep-links the upstream file.',
    params: [
      {
        name: 'category',
        type: 'string',
        description:
          'Language dir: Python, Bash, Perl, Clang, Autoit, batch, HTML, etc, radare2stuff, radare2test, slides, wiki',
        required: false,
      },
      {
        name: 'kind',
        type: 'string',
        description: 'script, source, doc, webtool, slides, archive, binary, image, resource',
        required: false,
      },
      { name: 'ext', type: 'string', description: 'File extension, e.g. sh, py, pl, c', required: false },
      { name: 'keyword', type: 'string', description: 'Substring match against path', required: false },
      { name: 'limit', type: 'number', description: 'Max files (default 50, max 250)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadMmdIndex(assets);
      return {
        total: idx.counts.files,
        lastCommit: idx.lastCommit,
        tools: listMmdTools(idx, {
          category: args.category as string | undefined,
          kind: args.kind as string | undefined,
          ext: args.ext as string | undefined,
          keyword: args.keyword as string | undefined,
          limit: Math.min((args.limit as number) ?? 50, 250),
        }),
      };
    },
  });

  add({
    name: 'mmd_get_category',
    description:
      'Return one MMD category (language directory) with its full file listing and sizes. Use mmd_list_tools or the index to discover categories.',
    params: [{ name: 'category', type: 'string', description: 'e.g. Python, Bash, radare2stuff', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getMmdCategory(assets, args.category as string);
    },
  });

  add({
    name: 'mmd_recent_activity',
    description:
      'Recent MMD upstream commits (activity feed) plus repository counts. The manifest is rebuilt weekly by the sync workflow, so new upstream pushes surface here.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadMmdIndex(assets);
      const commits = await loadMmdCommits(assets);
      return {
        counts: idx.counts,
        lastCommit: idx.lastCommit,
        commits: commits?.commits ?? idx.recentCommits,
        cache: mmdCacheStats(),
      };
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  RansomScope (rsc_*) — TLP:CLEAR STIX/TAXII mirror. Restricted
  //  ransomware.live records are withheld by the producer.
  // ══════════════════════════════════════════════════════════════════════
  add({
    name: 'rsc_list_groups',
    description: 'List ransomware groups from the RansomScope TLP:CLEAR STIX bundle (14 actors). Filter by keyword.',
    params: [
      { name: 'keyword', type: 'string', description: 'Name, slug, alias or description substring', required: false },
      { name: 'limit', type: 'number', description: 'Max groups (default 50)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return {
        source: 'https://ransomscope.com',
        groups: filterRscRows(
          await loadRscGroups(assets),
          { q: args.keyword as string | undefined, limit: (args.limit as number) ?? 50 },
          ['name', 'slug', 'aliases', 'description']
        ),
      };
    },
  });
  add({
    name: 'rsc_get_group',
    description: 'Return one RansomScope group by slug, STIX id or exact name.',
    params: [{ name: 'slug', type: 'string', description: 'Slug, STIX id or name', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getRscGroup(await loadRscGroups(assets), String(args.slug ?? '')) ?? { error: 'group_not_found' };
    },
  });
  add({
    name: 'rsc_list_iocs',
    description:
      'List IOCs from the RansomScope TLP:CLEAR bundle (ThreatFox hashes/IPs/domains/URLs). Filter by type, group or keyword.',
    params: [
      { name: 'ioc_type', type: 'string', description: 'sha256, sha1, md5, ip, domain, url', required: false },
      { name: 'group', type: 'string', description: 'Attributed group name substring', required: false },
      { name: 'keyword', type: 'string', description: 'Value substring', required: false },
      { name: 'limit', type: 'number', description: 'Max IOCs (default 50)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return {
        source: 'https://ransomscope.com/iocs',
        iocs: filterRscRows(
          await loadRscIocs(assets),
          {
            q: args.keyword as string | undefined,
            type: args.ioc_type as string | undefined,
            group: args.group as string | undefined,
            limit: (args.limit as number) ?? 50,
          },
          ['type', 'value', 'groupName']
        ),
      };
    },
  });
  add({
    name: 'rsc_list_cves',
    description: 'List CVEs from the RansomScope TLP:CLEAR bundle (NVD/CISA KEV metadata). Filter by keyword.',
    params: [
      { name: 'keyword', type: 'string', description: 'CVE id, vendor, product or description', required: false },
      { name: 'limit', type: 'number', description: 'Max CVEs (default 50)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return {
        source: 'https://ransomscope.com/cves',
        cves: filterRscRows(
          await loadRscCves(assets),
          { q: args.keyword as string | undefined, limit: (args.limit as number) ?? 50 },
          ['cveId', 'vendor', 'product', 'description']
        ),
      };
    },
  });
  add({
    name: 'rsc_list_detections',
    description:
      'List KQL/Sigma/YARA/SPL detection rules from the RansomScope TLP:CLEAR bundle. Filter by rule type, group or keyword.',
    params: [
      { name: 'rule_type', type: 'string', description: 'kql, sigma, yara, spl', required: false },
      { name: 'group', type: 'string', description: 'Attributed group name substring', required: false },
      { name: 'keyword', type: 'string', description: 'Rule name substring', required: false },
      { name: 'limit', type: 'number', description: 'Max rules (default 50)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return {
        source: 'https://ransomscope.com/detections',
        detections: filterRscRows(
          await loadRscDetections(assets),
          {
            q: args.keyword as string | undefined,
            ruleType: args.rule_type as string | undefined,
            group: args.group as string | undefined,
            limit: (args.limit as number) ?? 50,
          },
          ['name', 'ruleType', 'groupName']
        ),
      };
    },
  });
  add({
    name: 'rsc_stats',
    description:
      'Counts, licence, upstream source policy and cache state for the RansomScope mirror. Confirms restricted-source records are withheld.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadRansomScopeIndex(assets);
      return {
        counts: idx.counts,
        licence: idx.upstream.licence,
        sourcePolicy: idx.upstream.sourcePolicy,
        notes: idx.notes,
        cache: ransomScopeCacheStats(),
      };
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  BreachHouse (bh_*) — public-HTML metadata mirror. The upstream JSON
  //  API is disallowed by robots.txt and is never called.
  // ══════════════════════════════════════════════════════════════════════
  add({
    name: 'bh_list_victims',
    description:
      'List ransomware victims mirrored from breach.house public tracker (target, actor, country, sector, discovery date, leak status).',
    params: [
      { name: 'keyword', type: 'string', description: 'Target substring', required: false },
      { name: 'group', type: 'string', description: 'Threat actor substring', required: false },
      { name: 'country', type: 'string', description: 'ISO-2 country code', required: false },
      { name: 'leak_status', type: 'string', description: 'leaked, pending, deleted', required: false },
      { name: 'limit', type: 'number', description: 'Max victims (default 50)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return {
        source: 'https://breach.house',
        victims: filterBhRows(await loadBhVictims(assets), {
          q: args.keyword as string | undefined,
          group: args.group as string | undefined,
          country: args.country as string | undefined,
          leakStatus: args.leak_status as string | undefined,
          limit: (args.limit as number) ?? 50,
        }),
      };
    },
  });
  add({
    name: 'bh_list_groups',
    description:
      'List ransomware groups from the breach.house public group index with target counts and last-seen dates.',
    params: [
      { name: 'keyword', type: 'string', description: 'Group name substring', required: false },
      { name: 'limit', type: 'number', description: 'Max groups (default 100)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return {
        source: 'https://breach.house/groups',
        groups: filterBhRows(
          await loadBhGroups(assets),
          { q: args.keyword as string | undefined, limit: (args.limit as number) ?? 100 },
          ['name', 'slug']
        ),
      };
    },
  });
  add({
    name: 'bh_list_breaches',
    description:
      'List data breaches mirrored from breach.house public breach tracker. Filter by keyword, group, country or leak status.',
    params: [
      { name: 'keyword', type: 'string', description: 'Target substring', required: false },
      { name: 'group', type: 'string', description: 'Source/actor substring', required: false },
      { name: 'country', type: 'string', description: 'ISO-2 country code', required: false },
      { name: 'leak_status', type: 'string', description: 'Leak status', required: false },
      { name: 'limit', type: 'number', description: 'Max breaches (default 50)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return {
        source: 'https://breach.house/all_breaches',
        breaches: filterBhRows(await loadBhBreaches(assets), {
          q: args.keyword as string | undefined,
          group: args.group as string | undefined,
          country: args.country as string | undefined,
          leakStatus: args.leak_status as string | undefined,
          limit: (args.limit as number) ?? 50,
        }),
      };
    },
  });
  add({
    name: 'bh_list_countries',
    description:
      'List countries with per-type attack counts from the breach.house public country index. Use code for one country.',
    params: [
      { name: 'code', type: 'string', description: 'ISO-2 code, e.g. US', required: false },
      { name: 'keyword', type: 'string', description: 'Country name substring', required: false },
      { name: 'limit', type: 'number', description: 'Max countries (default 100)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const countries = await loadBhCountries(assets);
      if (args.code) return getBhCountry(countries, String(args.code)) ?? { error: 'country_not_found' };
      return {
        source: 'https://breach.house/countries',
        countries: filterBhRows(
          countries,
          { q: args.keyword as string | undefined, limit: (args.limit as number) ?? 100 },
          ['code', 'name']
        ),
      };
    },
  });
  add({
    name: 'bh_stats',
    description:
      'Counts, licence and cache state for the BreachHouse metadata mirror. Never calls the upstream JSON API.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadBreachHouseIndex(assets);
      return {
        counts: idx.counts,
        licence: idx.upstream.licence,
        apiAccess: idx.upstream.apiAccess,
        notes: idx.notes,
        cache: breachHouseCacheStats(),
      };
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  Rulehound — MITRE ATT&CK detection-rule catalog (rh_*)
  // ══════════════════════════════════════════════════════════════════════
  add({
    name: 'rh_search_rules',
    description:
      'Search ~12k MITRE ATT&CK detection rules from Sigma, Splunk, Elastic, Sublime, Panther and Anvilogic. Filter by text, source, severity, tactic/technique ID or platform. Returns slim rules with upstream URLs.',
    params: [
      {
        name: 'q',
        type: 'string',
        description: 'Free-text search over title, ID, techniques, source and platform',
        required: false,
      },
      { name: 'source', type: 'string', description: 'Rule repository name', required: false },
      { name: 'severity', type: 'string', description: 'critical/high/medium/low/info', required: false },
      { name: 'tactic', type: 'string', description: 'ATT&CK tactic name or TA id', required: false },
      { name: 'technique', type: 'string', description: 'ATT&CK technique ID, e.g. T1055.009', required: false },
      { name: 'platform', type: 'string', description: 'Platform / log source substring', required: false },
      { name: 'limit', type: 'number', description: 'Page size (default 25, max 200)', required: false },
      { name: 'offset', type: 'number', description: 'Result offset', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadRulehoundIndex(assets);
      const res = filterRulehoundRules(idx, {
        q: args.q as string | undefined,
        source: args.source as string | undefined,
        severity: args.severity as string | undefined,
        tactic: args.tactic as string | undefined,
        technique: args.technique as string | undefined,
        platform: args.platform as string | undefined,
        limit: Math.min((args.limit as number) ?? 25, 200),
        offset: (args.offset as number) ?? 0,
      });
      return { total: res.total, returned: res.returned, offset: res.offset, syncedAt: idx.syncedAt, rules: res.rules };
    },
  });

  add({
    name: 'rh_get_rule',
    description:
      'Return one Rulehound detection rule by Rule ID (UUID), including all mapped ATT&CK tactics/techniques and its upstream repository URL.',
    params: [{ name: 'id', type: 'string', description: 'Rule ID (UUID)', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadRulehoundIndex(assets);
      const rule = getRulehoundRule(idx, args.id as string);
      return rule ? { rule, sourceUrl: idx.sourceUrl } : { error: 'rule_not_found', id: args.id };
    },
  });

  add({
    name: 'rh_stats',
    description:
      'Rulehound catalog stats: unique rules, per-tactic tab counts, rule-source and severity breakdowns, sync time and cache state.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadRulehoundIndex(assets);
      return {
        counts: idx.counts,
        tabs: idx.tabs,
        ruleSources: idx.ruleSources,
        syncedAt: idx.syncedAt,
        sourceUrl: idx.sourceUrl,
        cache: rulehoundCacheStats(),
      };
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  SecurityContext — keyless open-source supply-chain / CVE API (sc_*)
  // ══════════════════════════════════════════════════════════════════════
  add({
    name: 'sc_index',
    description:
      'SecurityContext dataset index: counts, finding totals, source freshness and the last 7 days of changes (newly exploited CVEs, new public exploits, severity raises). Call first before other sc_* tools.',
    params: [{ name: 'signal', type: 'string', description: 'all (default) or high', required: false }],
    execute: async (args) => {
      const res = await securityContextQuery('index', {
        params: args.signal ? { signal: args.signal as string } : undefined,
      });
      return { data: res.data, upstream: res.url, cached: res.cached };
    },
  });

  add({
    name: 'sc_search',
    description:
      'Search SecurityContext repositories, CVEs, packages, libraries, products or organizations with REST-equivalent filters (q, severity, finding, exploit, cve, package, organization, ecosystem, vendor, product, sort, limit, cursor).',
    params: [
      {
        name: 'type',
        type: 'string',
        description: 'repositories|cves|packages|libraries|products|organizations',
        required: true,
      },
      { name: 'q', type: 'string', description: 'Keywords', required: false },
      { name: 'severity', type: 'string', description: 'critical/high/medium/low/none', required: false },
      { name: 'finding', type: 'string', description: 'Finding type', required: false },
      { name: 'exploit', type: 'string', description: 'Exploit type', required: false },
      { name: 'cve', type: 'string', description: 'CVE id', required: false },
      { name: 'package', type: 'string', description: 'ecosystem/name', required: false },
      { name: 'organization', type: 'string', description: 'GitHub owner', required: false },
      { name: 'limit', type: 'number', description: 'Page size 1-100', required: false },
      { name: 'cursor', type: 'string', description: 'Pagination cursor', required: false },
    ],
    execute: async (args) => {
      const type = args.type as 'repositories' | 'cves' | 'packages' | 'libraries' | 'products' | 'organizations';
      if (!['repositories', 'cves', 'packages', 'libraries', 'products', 'organizations'].includes(type)) {
        throw new Error(`unsupported sc_search type: ${type}`);
      }
      const params: Record<string, string | number> = {};
      for (const k of ['q', 'severity', 'finding', 'exploit', 'cve', 'package', 'organization', 'limit', 'cursor']) {
        if (args[k] !== undefined) params[k] = args[k] as string | number;
      }
      const res = await securityContextQuery(type, { params });
      return { data: res.data, upstream: res.url, cached: res.cached };
    },
  });

  add({
    name: 'sc_get',
    description:
      'Get one SecurityContext object: repository (owner/name), CVE, package (ecosystem/name), organization, library, or a product version (value=vendor/product + version).',
    params: [
      {
        name: 'type',
        type: 'string',
        description: 'repository|cve|package|organization|library|product',
        required: true,
      },
      { name: 'value', type: 'string', description: 'Object key', required: true },
      { name: 'version', type: 'string', description: 'Product version (type=product only)', required: false },
    ],
    execute: async (args) => {
      const type = args.type as string;
      const value = args.value as string;
      if (type === 'product') {
        const parts = value.split('/');
        if (parts.length !== 2 || !args.version)
          throw new Error('type=product needs value="vendor/product" and version');
        const res = await securityContextQuery('productVersion', { value, version: args.version as string });
        return { data: res.data, upstream: res.url, cached: res.cached };
      }
      if (!['repository', 'cve', 'package', 'organization', 'library'].includes(type)) {
        throw new Error(`unsupported sc_get type: ${type}`);
      }
      const res = await securityContextQuery(type as 'repository' | 'cve' | 'package' | 'organization' | 'library', {
        value,
      });
      return { data: res.data, upstream: res.url, cached: res.cached };
    },
  });

  add({
    name: 'sc_stack',
    description:
      'Check up to 50 software package versions (ecosystem/name@version, purl or CPE) in one call: affected/clean/undetermined verdicts with advisories, fixed versions and exploitation signals.',
    params: [
      { name: 'packages', type: 'string', description: 'Comma-separated package versions (max 50)', required: true },
    ],
    execute: async (args) => {
      const p = String(args.packages ?? '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
        .slice(0, 50);
      if (!p.length) throw new Error('packages must contain at least one entry');
      const res = await securityContextQuery('stack', { params: { p: p.join(',') } });
      return { data: res.data, upstream: res.url, cached: res.cached };
    },
  });

  add({
    name: 'sc_stats',
    description: 'SecurityContext client cache stats (L1 entries/hits/misses, keyless 60 req/min upstream).',
    params: [],
    execute: async () => securityContextCacheStats(),
  });

  // ══════════════════════════════════════════════════════════════════════
  //  AAD — ThreatDefence agentic attack detections (aad_*)
  // ══════════════════════════════════════════════════════════════════════
  add({
    name: 'aad_list_frameworks',
    description:
      'List AI-agent attack frameworks covered by ThreatDefence Agentic Attack Detections (MIT): 82 frameworks with KQL hunts, Sigma, Suricata, YARA, indicator counts and reported in-the-wild use. Filter by keyword or minimum rule/indicator counts.',
    params: [
      {
        name: 'keyword',
        type: 'string',
        description: 'Substring match against name/slug/description',
        required: false,
      },
      { name: 'min_indicators', type: 'number', description: 'Minimum sourced indicator count', required: false },
      { name: 'min_rules', type: 'number', description: 'Minimum combined hunt/rule count', required: false },
      { name: 'limit', type: 'number', description: 'Max rows (default 50, max 200)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadAadIndex(assets);
      return {
        total: idx.frameworks.length,
        source: idx.source,
        frameworks: filterAadFrameworks(idx.frameworks, {
          keyword: args.keyword as string | undefined,
          minIndicators: args.min_indicators as number | undefined,
          minRules: args.min_rules as number | undefined,
          limit: Math.min((args.limit as number) ?? 50, 200),
        }),
      };
    },
  });

  add({
    name: 'aad_get_framework',
    description:
      'Return one agentic attack framework: coverage counts, ATT&CK techniques with rule-count scores, sourced indicators (value, confidence, context, publication) and an upstream deep link. Use aad_list_frameworks first to discover slugs.',
    params: [
      { name: 'slug', type: 'string', description: 'Framework slug, e.g. artex, cairn, pentagi', required: true },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getAadFramework(assets, args.slug as string);
    },
  });

  add({
    name: 'aad_list_indicators',
    description:
      'Search the sourced indicator set (1,800+ values across 16 IOC types: user_agent, ipv4, domain, url, sha256, file_path, uri_string, docker_image, favicon_mmh3, etc). Each row carries confidence, context, source publication and framework.',
    params: [
      { name: 'type', type: 'string', description: 'IOC type, e.g. user_agent, ipv4, domain', required: false },
      { name: 'framework', type: 'string', description: 'Framework slug filter', required: false },
      { name: 'keyword', type: 'string', description: 'Substring match against value/context/source', required: false },
      { name: 'limit', type: 'number', description: 'Max rows (default 50, max 500)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const items = await filterAadIndicators(assets, {
        type: args.type as string | undefined,
        framework: args.framework as string | undefined,
        keyword: args.keyword as string | undefined,
        limit: Math.min((args.limit as number) ?? 50, 500),
      });
      return { returned: items.length, indicators: items };
    },
  });

  add({
    name: 'aad_attack_coverage',
    description:
      'Return the consolidated ATT&CK Navigator layer: 124 techniques scored by how many rules name each one, with rule descriptions in the comments.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return loadAadAttack(assets);
    },
  });

  add({
    name: 'aad_stats',
    description:
      'Agentic Attack Detections corpus stats (frameworks, indicators by type, ATT&CK techniques, shared rule inventory) and cache state.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadAadIndex(assets);
      return {
        source: idx.source,
        sourceUrl: idx.sourceUrl,
        license: idx.license,
        stats: idx.stats,
        indicatorTypes: idx.indicatorTypes,
        cache: aadCacheStats(),
      };
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  ART — Atomic Red Team catalog (art_*)
  // ══════════════════════════════════════════════════════════════════════
  add({
    name: 'art_list_techniques',
    description:
      'List Atomic Red Team ATT&CK techniques (353 techniques, ~1,950 tests) as presented by atomicredteam.io. Filter by platform, executor type, subtechnique flag, minimum test count or keyword.',
    params: [
      { name: 'keyword', type: 'string', description: 'Substring match against id/display name', required: false },
      { name: 'platform', type: 'string', description: 'windows, linux, macos, containers, iaas:aws', required: false },
      {
        name: 'executor',
        type: 'string',
        description: 'powershell, sh, bash, command_prompt, manual',
        required: false,
      },
      { name: 'subtechnique', type: 'boolean', description: 'Only sub-techniques', required: false },
      { name: 'min_tests', type: 'number', description: 'Minimum number of atomic tests', required: false },
      { name: 'limit', type: 'number', description: 'Max rows (default 50, max 400)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadArtIndex(assets);
      return {
        total: idx.techniques.length,
        source: idx.source,
        techniques: filterArtTechniques(idx.techniques, {
          keyword: args.keyword as string | undefined,
          platform: args.platform as string | undefined,
          executor: args.executor as string | undefined,
          subtechnique: args.subtechnique as boolean | undefined,
          minTests: args.min_tests as number | undefined,
          limit: Math.min((args.limit as number) ?? 50, 400),
        }),
      };
    },
  });

  add({
    name: 'art_get_technique',
    description:
      'Return one Atomic Red Team technique with test metadata: test names, GUIDs, plain descriptions, platforms, executor type/elevation, input argument names and dependency counts. Raw commands are not vendored; every test deep-links upstream.',
    params: [{ name: 'id', type: 'string', description: 'ATT&CK technique id, e.g. T1059.001', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getArtTechnique(assets, String(args.id).toUpperCase());
    },
  });

  add({
    name: 'art_stats',
    description:
      'Atomic Red Team catalog stats: techniques, tests, platform and executor breakdowns, plus cache state.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadArtIndex(assets);
      return {
        source: idx.source,
        sourceUrl: idx.sourceUrl,
        siteUrl: idx.siteUrl,
        license: idx.license,
        stats: idx.stats,
        platformCounts: idx.platformCounts,
        executorCounts: idx.executorCounts,
        cache: artCacheStats(),
      };
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  NOVA — prompt pattern matching (nova_*)
  //  Edge keyword/regex stage; semantics/llm are fail-closed gates.
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'nova_list_rules',
    description:
      'List NOVA prompt-hunting rules (69 total). Filter by category (e.g. prompt_manipulation/jailbreak), severity, keyword, or keyword_only (fully edge-evaluable).',
    params: [
      { name: 'category', type: 'string', description: 'Category slug', required: false },
      { name: 'severity', type: 'string', description: 'critical, high, medium, low', required: false },
      { name: 'keyword', type: 'string', description: 'Substring match', required: false },
      { name: 'keyword_only', type: 'boolean', description: 'Only fully edge-evaluable rules', required: false },
      { name: 'limit', type: 'number', description: 'Max rules (default 50)', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadNovaIndex(assets);
      return {
        total: idx.counts.rules,
        rules: listNovaRules(idx, {
          category: args.category as string | undefined,
          severity: args.severity as string | undefined,
          keyword: args.keyword as string | undefined,
          keywordOnly: args.keyword_only as boolean | undefined,
          limit: (args.limit as number) ?? 50,
        }),
      };
    },
  });

  add({
    name: 'nova_get_rule',
    description:
      'Return the full NOVA rule body: keyword/regex patterns, semantic + LLM prompts, condition. Use nova_list_rules first.',
    params: [{ name: 'name', type: 'string', description: 'Rule name', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getNovaRule(assets, args.name as string);
    },
  });

  add({
    name: 'nova_scan_prompt',
    description:
      'Scan a prompt against NOVA rules on the edge (keyword/regex stage with Unicode normalization). Gated rules return needs-semantics/needs-llm instead of false negatives. The prompt never leaves the isolate.',
    params: [
      { name: 'prompt', type: 'string', description: 'Prompt text (up to 50KB)', required: true },
      { name: 'rule', type: 'string', description: 'Single rule name', required: false },
      { name: 'category', type: 'string', description: 'Only scan this category', required: false },
      { name: 'keyword_only', type: 'boolean', description: 'Only fully edge-evaluable rules', required: false },
      { name: 'limit', type: 'number', description: 'Max rules to evaluate', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadNovaIndex(assets);
      let slim = idx.rules;
      if (args.rule) slim = slim.filter((r) => r.name.toLowerCase() === (args.rule as string).toLowerCase());
      if (args.category)
        slim = slim.filter((r) => (r.category ?? '').toLowerCase() === (args.category as string).toLowerCase());
      if (args.keyword_only) slim = slim.filter((r) => r.keywordOnly);
      if (args.limit) slim = slim.slice(0, args.limit as number);
      const full = (await Promise.all(slim.map((r) => getNovaRule(assets, r.name)))).filter((r) => r !== null);
      const results = full.map((r) => scanNovaPrompt(r, args.prompt as string));
      return {
        matched: results.some((r) => r.matched),
        rulesEvaluated: full.length,
        matches: results
          .filter((r) => r.matched)
          .map((m) => ({ rule: m.ruleName, matchingKeywords: m.matchingKeywords })),
        gated: results
          .filter((r) => r.verdict === 'needs-semantics' || r.verdict === 'needs-llm')
          .map((g) => ({ rule: g.ruleName, verdict: g.verdict })),
      };
    },
  });

  add({
    name: 'nova_taxonomy',
    description: 'NOVA threat taxonomy: 4 categories with 38 threat types and examples.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return loadNovaTaxonomy(assets);
    },
  });

  add({
    name: 'nova_stats',
    description: 'NOVA manifest stats: rule/pattern counts, severity mix, keyword-only coverage, cache ratios.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadNovaIndex(assets);
      return { counts: idx.counts, bySeverity: idx.bySeverity, cache: novaCacheStats() };
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  DENALI — evidence-led AI security (denali_*)
  //  Rule reference + taxonomy + stateless sliding-window checks.
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'denali_list_rules',
    description:
      'List the 9 deterministic Denali rules (3 issue + 6 runtime detection) with UIDs, thresholds, and evidence bounds. Filter by kind or keyword.',
    params: [
      { name: 'kind', type: 'string', description: 'issue or runtime_detection', required: false },
      { name: 'keyword', type: 'string', description: 'Substring match', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const data = await loadDenaliRules(assets);
      return {
        total: data.total,
        rules: listDenaliRules(data, {
          kind: args.kind as string | undefined,
          keyword: args.keyword as string | undefined,
        }),
      };
    },
  });

  add({
    name: 'denali_get_rule',
    description:
      'Return one Denali rule: inputs, thresholds/windows/scopes, and what the evidence does NOT prove. Use denali_list_rules first.',
    params: [{ name: 'uid', type: 'string', description: 'Rule UID', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const data = await loadDenaliRules(assets);
      return getDenaliRule(data, args.uid as string);
    },
  });

  add({
    name: 'denali_evaluate_activity',
    description:
      'Run Denali stateless checks over runtime activity JSON: repeated failed AI sign-ins (≥3/24h), high-impact consent grants, retrieval→mutation sequences (5m). Proves sequence + identity only — never intent.',
    params: [
      {
        name: 'activities',
        type: 'string',
        description:
          'JSON array of activities (max 500): category/outcome/occurredAt + actorUid/appId/session/operation/scopes',
        required: true,
      },
    ],
    execute: async (args) => {
      const raw = args.activities as unknown;
      const acts = (typeof raw === 'string' ? JSON.parse(raw) : raw) as DenaliActivity[];
      if (!Array.isArray(acts) || acts.length > 500)
        throw new Error('activities must be a JSON array of max 500 entries');
      const signins = evaluateFailedSignins(acts);
      const consents = acts.map((a) => classifyConsent(a)).filter((v) => v.isHighImpactConsent);
      const sequences = evaluateRiskySequences(acts);
      return {
        activitiesEvaluated: acts.length,
        findingCount: signins.candidates.length + consents.length + sequences.candidates.length,
        failedSignins: signins,
        highImpactConsents: consents.length,
        riskySequences: sequences,
      };
    },
  });

  add({
    name: 'denali_list_docs',
    description:
      'List the 38 Denali ADRs + guides (onboarding, code-to-cloud, runtime AIDR, hosted tenancy). Filter by kind or keyword.',
    params: [
      { name: 'kind', type: 'string', description: 'adr or guide', required: false },
      { name: 'keyword', type: 'string', description: 'Substring match', required: false },
    ],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return listDenaliDocs(assets, {
        kind: args.kind as string | undefined,
        keyword: args.keyword as string | undefined,
      });
    },
  });

  add({
    name: 'denali_get_doc',
    description: 'Return a verbatim Denali ADR/guide body (markdown). Use denali_list_docs first to discover slugs.',
    params: [{ name: 'slug', type: 'string', description: 'Doc slug', required: true }],
    execute: async (args) => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      return getDenaliDoc(assets, args.slug as string);
    },
  });

  add({
    name: 'denali_stats',
    description: 'Denali manifest stats: rule/taxonomy/doc counts, evidence principles, cache ratios.',
    params: [],
    execute: async () => {
      if (!assets) throw new Error('ASSETS binding unavailable');
      const idx = await loadDenaliIndex(assets);
      const tax = await loadDenaliTaxonomy(assets);
      return { counts: idx.counts, evidencePrinciples: tax.evidencePrinciples, cache: denaliCacheStats() };
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  SI ENRICH + HYPOTHESES (the 2 most useful remaining si_ tools)
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'si_enrich_ip',
    description:
      'Enrich a single IPv4/IPv6 address using IPinfo / AbuseIPDB / Shodan / Shodan-InternetDB / VPNAPI providers. Returns the same shape as upstream security-investigator/enrich_ips.py.',
    params: [{ name: 'ip', type: 'string', description: 'IPv4 or IPv6 address', required: true }],
    execute: async (args) => {
      const { enrichIp, isValidIp } = await import('../si-enrich');
      const ip = args.ip as string;
      if (!isValidIp(ip)) return { error: 'invalid_ip', ip, hint: 'Pass a valid IPv4 or IPv6 address.' };
      return enrichIp(env as unknown as Parameters<typeof enrichIp>[0], ip);
    },
  });

  add({
    name: 'si_hypos_generate',
    description:
      'HYPOS: hypothesis engine for threat hunting. Given a free-text anomaly description and optional IOCs / environment, return ranked hypotheses with kill-chain phase, MITRE techniques, what-to-look-for signals, sample KQL, and matched SI skills.',
    params: [
      {
        name: 'text',
        type: 'string',
        description: 'Free-text description of the anomaly (alert name, observed behaviour, user report)',
        required: true,
      },
      { name: 'iocs', type: 'string', description: 'Optional IOCs to bias scoring (comma-separated)', required: false },
      {
        name: 'environment',
        type: 'string',
        description: 'Environment: endpoint, identity, cloud, network, email, saas, unknown',
        required: false,
      },
    ],
    execute: async (args) => {
      const { siHyposGenerate } = await import('../si-hypos');
      return siHyposGenerate(
        {
          text: args.text as string,
          iocs: args.iocs ? (args.iocs as string).split(',').map((s) => s.trim()) : undefined,
          environment: args.environment as
            'endpoint' | 'identity' | 'cloud' | 'network' | 'email' | 'saas' | 'unknown' | undefined,
        },
        { ASSETS: assets }
      );
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  SOC AUTOMATION — soc_playbook_* (playbook CRUD + execute + runs + stats)
  //  The SOC automation platform lets the agent create, execute, and track
  //  incident response playbooks. This bridges the full playbook lifecycle.
  // ══════════════════════════════════════════════════════════════════════

  dnGet(
    'soc_playbook_list',
    'List SOC automation playbooks. Each playbook has a trigger (incident_created, alert_created, scheduled, manual), actions (webhook, email, MCP tool, create ticket, run script), and execution history.',
    () => '/api/v1/soc/playbooks',
    []
  );
  dnGet(
    'soc_playbook_get',
    'Get a specific SOC playbook by ID, including all actions, trigger config, and run history.',
    (a) => `/api/v1/soc/playbooks/${encodeURIComponent(String(a.id))}`,
    [{ name: 'id', description: 'Playbook ID', required: true }]
  );
  add({
    name: 'soc_playbook_create',
    description:
      'Create a new SOC automation playbook. Define a trigger (incident_created, alert_created, scheduled, webhook, manual) and a chain of actions (webhook, email, slack, MCP tool, create ticket, run script, wait, condition).',
    params: [
      { name: 'name', type: 'string', description: 'Playbook name', required: true },
      { name: 'description', type: 'string', description: 'What this playbook does', required: false },
      {
        name: 'trigger',
        type: 'string',
        description: 'Trigger type: incident_created, alert_created, scheduled, webhook, manual',
        required: false,
      },
    ],
    execute: async (args) => {
      return apiFetchWithMethod('/api/v1/soc/playbooks', 'POST', {
        name: args.name,
        description: args.description ?? '',
        trigger: args.trigger ?? 'manual',
        actions: [],
        enabled: false,
        tags: [],
      });
    },
  });
  add({
    name: 'soc_playbook_execute',
    description:
      'Execute a SOC playbook by ID. Triggers the action chain (webhook, email, MCP tool, etc.) and returns the run result with per-action status.',
    params: [
      { name: 'id', type: 'string', description: 'Playbook ID to execute', required: true },
      {
        name: 'trigger_event_id',
        type: 'string',
        description: 'Optional trigger event ID for correlation',
        required: false,
      },
    ],
    execute: async (args) => {
      return apiFetchWithMethod(`/api/v1/soc/playbooks/${encodeURIComponent(String(args.id))}/execute`, 'POST', {
        trigger_event_id: args.trigger_event_id,
      });
    },
  });
  dnGet(
    'soc_playbook_runs',
    'List recent SOC playbook execution runs with status, duration, and per-action results.',
    () => '/api/v1/soc/runs',
    []
  );
  dnGet(
    'soc_playbook_run_get',
    'Get a specific SOC playbook run by ID, including per-action execution results, outputs, and timing.',
    (a) => `/api/v1/soc/runs/${encodeURIComponent(String(a.id))}`,
    [{ name: 'id', description: 'Run ID', required: true }]
  );
  dnGet(
    'soc_playbook_stats',
    'Get SOC automation statistics: total playbooks, enabled count, playbooks by trigger, total runs, success rate, average duration.',
    () => '/api/v1/soc/stats',
    []
  );

  // ══════════════════════════════════════════════════════════════════════
  //  SOC INVESTIGATION — soc_cve_report, live IOC stream, threat pulse
  //  These give the agent SOC-specific investigation capabilities: generate
  //  SOC-ready CVE reports, pull live IOC streams, and get the current
  //  threat pulse for situational awareness.
  // ══════════════════════════════════════════════════════════════════════

  add({
    name: 'soc_cve_report',
    description:
      'Generate a SOC-ready CVE report with CVSS, KEV status, EPSS, PoC availability, affected products, and recommended actions. Returns markdown or JSON.',
    params: [
      { name: 'cve', type: 'string', description: 'CVE ID (e.g. CVE-2024-3094)', required: true },
      {
        name: 'format',
        type: 'string',
        description: 'Output format: json or markdown (default json)',
        required: false,
      },
    ],
    execute: async (args) => {
      const fmt = args.format === 'markdown' ? '' : '/json';
      return apiFetchWithMethod(`/api/v1/soc-cve-report${fmt}`, 'POST', { cve: args.cve });
    },
  });

  // ══════════════════════════════════════════════════════════════════════
  //  ADDITIONAL OSINT / INVESTIGATION TOOLS
  //  Niche tools that round out the SOC investigation capability.
  // ══════════════════════════════════════════════════════════════════════

  dnGet(
    'fbi_wanted_search',
    'Search the FBI Most Wanted list for cyber criminals by name, keyword, or crime category.',
    (a) => `/api/v1/fbi-wanted/search?q=${encodeURIComponent(String(a.q))}`,
    [{ name: 'q', description: 'Search query (name, keyword, crime)', required: true }]
  );
  dnGet(
    'fbi_wanted_list',
    'List FBI Most Wanted cyber criminals. Returns name, aliases, description, reward, and mugshot.',
    () => '/api/v1/fbi-wanted',
    []
  );
  dnGet(
    'interpol_search',
    'Search INTERPOL notices (Red Notices, Yellow Notices) by name or keyword.',
    (a) => `/api/v1/interpol/search?q=${encodeURIComponent(String(a.q))}`,
    [{ name: 'q', description: 'Search query', required: true }]
  );
  dnGet(
    'interpol_notice_detail',
    'Get a specific INTERPOL notice by ID.',
    (a) => `/api/v1/interpol/${encodeURIComponent(String(a.id))}`,
    [{ name: 'id', description: 'Notice ID', required: true }]
  );
  dnGet(
    'fullhunt_domain',
    "Search FullHunt for a domain's attack surface: exposed services, subdomains, ports, and technologies.",
    (a) => `/api/v1/fullhunt/domain?domain=${encodeURIComponent(String(a.domain))}`,
    [{ name: 'domain', description: 'Domain name', required: true }]
  );
  dnGet(
    'fullhunt_subdomains',
    'Enumerate subdomains for a domain via FullHunt.',
    (a) => `/api/v1/fullhunt/subdomains?domain=${encodeURIComponent(String(a.domain))}`,
    [{ name: 'domain', description: 'Domain name', required: true }]
  );
  dnGet(
    'google_dorks',
    'Generate Google dorks for OSINT investigation of a domain (sensitive files, exposed credentials, admin panels, etc.).',
    (a) => `/api/v1/google-dorks?domain=${encodeURIComponent(String(a.domain))}`,
    [{ name: 'domain', description: 'Domain to generate dorks for', required: true }]
  );
  dnGet(
    'mozilla_tls_scan',
    "Scan a domain's TLS/SSL configuration against Mozilla's modern intermediate compatibility standards. Returns grade, protocol versions, cipher suites, and recommendations.",
    (a) => `/api/v1/mozilla-tls-scan?domain=${encodeURIComponent(String(a.domain))}`,
    [{ name: 'domain', description: 'Domain to scan', required: true }]
  );
  dnGet(
    'virushee_check',
    'Check a file hash against Virushee (community malware scanner). Returns detection ratio, AV verdicts, and file metadata.',
    (a) => `/api/v1/virushee/check?hash=${encodeURIComponent(String(a.hash))}`,
    [{ name: 'hash', description: 'File hash (SHA-256, MD5, SHA-1)', required: true }]
  );
  dnGet(
    'cerast_domain_search',
    'Search Cerast for domain threat intelligence: malware associations, C2 infrastructure, and reputation data.',
    (a) => `/api/v1/cerast/domain?domain=${encodeURIComponent(String(a.domain))}`,
    [{ name: 'domain', description: 'Domain to search', required: true }]
  );
  dnGet(
    'threatmon_infostealer_search',
    'Search ThreatMon for infostealer logs by email, domain, or username. Returns compromised credentials and stealer family.',
    (a) => `/api/v1/threatmon/search?q=${encodeURIComponent(String(a.q))}`,
    [{ name: 'q', description: 'Search query (email, domain, username)', required: true }]
  );
  dnGet(
    'heatwave_lookup',
    'Check a SENDING domain against the Validity Heatwave cold-email blocklist: warming/active/pre-warming status, stage, score band, related domains. Warming is not phishing; not-listed is not clean.',
    (a) => `/api/v1/heatwave/lookup?domain=${encodeURIComponent(String(a.domain))}`,
    [{ name: 'domain', description: 'Bare sending domain, e.g. example.com', required: true }]
  );
  dnGet(
    'tg_live_search',
    'Keyword-search public Telegram channels live (stateless, nothing stored). AND-semantics; returns snippets, permalinks, per-channel diagnostics.',
    (a) =>
      `/api/v1/tg-live-search?q=${encodeURIComponent(String(a.q))}${a.channels ? `&channels=${encodeURIComponent(String(a.channels))}` : ''}`,
    [
      { name: 'q', description: 'Keywords, e.g. CVE-2026-1234 rce', required: true },
      { name: 'channels', description: 'Comma-separated handles, max 8 (default: CVE/breach batch)', required: false },
    ]
  );
  dnGet(
    'dehash_lookup',
    'Search DeHashed for leaked credentials by email, username, domain, or phone. Returns plaintext passwords, hashes, and breach sources.',
    (a) => `/api/v1/dehash?q=${encodeURIComponent(String(a.q))}`,
    [{ name: 'q', description: 'Search query (email, username, domain, phone)', required: true }]
  );
  dnGet(
    'btc_abuse_check',
    'Check a Bitcoin address against the Bitcoin Abuse database. Returns abuse reports, scam associations, and report count.',
    (a) => `/api/v1/btc-abuse?address=${encodeURIComponent(String(a.address))}`,
    [{ name: 'address', description: 'Bitcoin address', required: true }]
  );
  dnGet(
    'onion_lookup',
    'Look up a .onion address in the onion directory (Ahmia, Tor66, etc.). Returns title, description, categories, and status.',
    (a) => `/api/v1/onion-lookup?address=${encodeURIComponent(String(a.address))}`,
    [{ name: 'address', description: '.onion address', required: true }]
  );
  dnGet(
    'analyze_report',
    'Analyze a threat intelligence report (URL or text) and extract IOCs, TTPs, MITRE techniques, and actor attributions automatically.',
    (a) => `/api/v1/report-analyzer?url=${encodeURIComponent(String(a.url))}`,
    [{ name: 'url', description: 'Report URL to analyze', required: true }]
  );

  return tools;
}
