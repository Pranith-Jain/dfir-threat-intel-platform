/**
 * Searchable page index.
 *
 * Why this exists:
 *   The Unified Search omnibox (and the ⌘K command palette) used to match
 *   only the `SECTIONS` tiles in `threatintel-sections.ts` and
 *   `dfir/tool-sections.ts`. Those tile catalogs are intentionally lean
 *   (~24 + ~138 entries) - they describe the marketing surface, not the
 *   full route table. App.tsx registers ~336 paths, so the previous
 *   search was missing the majority of routable subpages (most tab
 *   variants, every /threatintel/* hub, every DFIR /tools/* leaf, the
 *   admin app, the wiki articles, etc.).
 *
 *   This file is the canonical "find any subpage" registry. The Unified
 *   Search page merges it with the tool catalogs, the IOC quick-actions,
 *   and the server-side `/api/v1/unified-search` so a query returns
 *   matches across all four layers.
 *
 * Source-of-truth ordering:
 *   1. PORTFOLIO_PAGES, DFIR_PAGES, THREATINTEL_PAGES, ADMIN_PAGES -
 *      explicit, hand-curated entries. Edit these when a new page
 *      ships; the search picks it up automatically. The blog index
 *      and per-post page live in PORTFOLIO_PAGES because they share
 *      the same chrome as the rest of the portfolio.
 *   2. The PAGES export concatenates the four arrays. Parametrized
 *      routes (e.g. /threatintel/wiki/:slug) carry a `:param` in
 *      their `path` and surface via the "Page" kind on the omnibox
 *      without needing to know a specific slug.
 *
 * What this file does NOT do:
 *   - It does not lazy-load page components. The search matches by
 *     `path` only and navigates via `react-router` <Link>. The
 *     destination chunk is loaded by the router on click.
 *   - It does not replace `SECTIONS` / `tool-sections.ts` - those
 *     files own the visual tile grid for /threatintel and /dfir. This
 *     index is a parallel data source used solely for search.
 *
 * If you add a new route to App.tsx:
 *   1. Add the path + label + description to the matching section
 *      array below.
 *   2. Run `npm test -- pages-index` to confirm the new path resolves
 *      and the `coversAllAppRoutes` test still passes.
 *
 * Last reviewed: alongside the Unified Search omnibox rebuild.
 */

export type PageGroup = 'portfolio' | 'dfir' | 'threatintel' | 'admin' | 'blog' | 'case-study' | 'osint';

export interface PageEntry {
  /** URL path the search result navigates to. Can include `:param`. */
  path: string;
  /** Display label shown as the result row title. */
  label: string;
  /** One-line context shown under the label. */
  description: string;
  /** Section / category hint shown alongside description. */
  sectionLabel: string;
  /** Top-level group - used to filter the index and tint badges. */
  group: PageGroup;
  /**
   * Free-form keyword bag for the matcher. Includes synonyms and
   * analyst vocabulary (e.g. "edr", "siem", "sigma", "ransomware")
   * that should surface this entry even when the label does not
   * literally contain them.
   */
  keywords?: readonly string[];
}

/* ------------------------------------------------------------------ */
/*  1. Portfolio (top-level)                                          */
/* ------------------------------------------------------------------ */

const PORTFOLIO_PAGES: readonly PageEntry[] = [
  {
    path: '/',
    label: 'Home',
    description: 'Landing page - overview, recent work, featured case studies, and call-to-action.',
    sectionLabel: 'Portfolio',
    group: 'portfolio',
  },
  {
    path: '/about',
    label: 'About',
    description: 'Background, focus areas, and how I approach threat-informed engineering.',
    sectionLabel: 'Portfolio',
    group: 'portfolio',
    keywords: ['bio', 'summary'],
  },
  {
    path: '/skills',
    label: 'Skills',
    description: 'Technical and tradecraft skills, grouped by domain and tooling.',
    sectionLabel: 'Portfolio',
    group: 'portfolio',
  },
  {
    path: '/threat-intel',
    label: 'Threat Intel',
    description:
      'CVE catalog, CISA KEV, IOC families, and sector-specific threat briefs - aggregated from NVD, KEV, and Daily-Hunt references.',
    sectionLabel: 'Portfolio',
    group: 'portfolio',
    keywords: ['cve', 'kev', 'ioc', 'sector', 'briefing', 'vulnerability', 'ransomware'],
  },
  {
    path: '/daily-briefs',
    label: 'Daily Intelligence Briefs',
    description:
      'AI-generated daily intelligence assessments covering OT/ICS cyber threats, deepfake/GenAI risks, and global disaster monitoring.',
    sectionLabel: 'Portfolio',
    group: 'portfolio',
    keywords: ['daily', 'brief', 'cyber', 'deepfake', 'disaster', 'intelligence', 'ot', 'ics', 'genai'],
  },
  {
    path: '/experience',
    label: 'Experience',
    description: 'Work history, role-by-role responsibilities, and the artifacts I owned.',
    sectionLabel: 'Portfolio',
    group: 'portfolio',
    keywords: ['resume', 'cv', 'work history', 'Threat hunter'],
  },
  {
    path: '/projects',
    label: 'Projects',
    description: 'Public projects and tools with a short writeup and a link to source.',
    sectionLabel: 'Portfolio',
    group: 'portfolio',
  },
  {
    path: '/projects/:slug',
    label: 'Case Study',
    description: 'Per-project deep dive - problem, approach, detection logic, and impact.',
    sectionLabel: 'Portfolio',
    group: 'case-study',
    keywords: ['writeup', 'case', 'study'],
  },
  {
    path: '/blog',
    label: 'Blog',
    description: 'Long-form posts on detection engineering, OSINT, and DFIR workflows.',
    sectionLabel: 'Portfolio',
    group: 'blog',
  },
  {
    path: '/blog/c/:type',
    label: 'Blog (by category)',
    description: 'Blog index pre-filtered by case-study category (CVE, actor, malware, etc.).',
    sectionLabel: 'Portfolio',
    group: 'blog',
  },
  {
    path: '/blog/t/:tag',
    label: 'Blog (by tag)',
    description: 'Blog index pre-filtered by a single tag - shareable landing page for a topic.',
    sectionLabel: 'Portfolio',
    group: 'blog',
  },
  {
    path: '/blog/:slug',
    label: 'Blog Post',
    description: 'A single blog post - narrative, IOCs, and detection logic.',
    sectionLabel: 'Portfolio',
    group: 'blog',
  },
  {
    path: '/copilot',
    label: 'Copilot (alias)',
    description: 'Legacy top-level alias for the Threat Intel Copilot inside the Tools hub.',
    sectionLabel: 'Portfolio',
    group: 'threatintel',
    keywords: ['ai', 'assistant', 'chat'],
  },
  {
    path: '/osint-tools',
    label: 'OSINT CLI Tools (alias)',
    description: 'Legacy top-level alias for the OSINT CLI tools view.',
    sectionLabel: 'Portfolio',
    group: 'threatintel',
    keywords: ['osint', 'cli', 'tools'],
  },
  {
    path: '/mcp',
    label: 'MCP Server',
    description:
      'Model Context Protocol catalog - 98 DFIR + threat-intel tools for AI agents (Claude Desktop, Cursor, VS Code).',
    sectionLabel: 'Portfolio',
    group: 'portfolio',
    keywords: ['mcp', 'model context protocol', 'claude', 'cursor', 'copilot', 'ai agent', 'tool manifest'],
  },
  {
    path: '/status',
    label: 'System Status',
    description:
      'Live health of every upstream feed the platform aggregates, with admiralty grade and info-credibility per source.',
    sectionLabel: 'Portfolio',
    group: 'portfolio',
    keywords: ['status', 'health', 'uptime', 'observability', 'admiralty'],
  },
  {
    path: '/winreg',
    label: 'Windows Registry Artifacts',
    description:
      '292 Windows Registry forensic artifact definitions across 16 categories, mapped to MITRE ATT&CK - from dfir-scripts.github.io.',
    sectionLabel: 'Portfolio',
    group: 'portfolio',
    keywords: ['registry', 'forensic', 'artifact', 'windows', 'dfir', 'regripper', 'recmd'],
  },
  {
    path: '/sigbase',
    label: 'Signature-Base YARA + IOCs',
    description:
      'Neo23x0 signature-base YARA rule set (746 rule files, 5,784 rules) plus 4 IOC lists (hashes, C2, filenames, keywords) - DRL 1.1.',
    sectionLabel: 'Portfolio',
    group: 'portfolio',
    keywords: ['yara', 'ioc', 'signature', 'rule', 'hash', 'c2', 'loki', 'thor', 'malware'],
  },
  {
    path: '/anarchy',
    label: 'Anarchy Course Catalog',
    description:
      'kazamadono.github.io course catalog mirror (1,708 courses, 20 tracks) with deep links, saved library, and progress - daily sync.',
    sectionLabel: 'Portfolio',
    group: 'portfolio',
    keywords: ['anarchy', 'courses', 'catalog', 'learning', 'tracks', 'library'],
  },
  {
    path: '/anarchy/c/:id',
    label: 'Anarchy Course',
    description: 'Single Anarchy course page - deep link, provider, duration, and recommendations.',
    sectionLabel: 'Portfolio',
    group: 'portfolio',
    keywords: ['anarchy', 'course', 'catalog', 'learning'],
  },
  {
    path: '/traceix',
    label: 'Traceix Hash Lookup',
    description:
      'SHA-256 hash antivirus/reputation lookup against traceix.com (PCEF) - per-engine verdicts: Safe, Malicious, Unknown, Failed.',
    sectionLabel: 'Portfolio',
    group: 'portfolio',
    keywords: ['traceix', 'hash', 'sha256', 'av', 'antivirus', 'reputation', 'pcef', 'perkins fund'],
  },
  {
    path: '/threatintel/external/cerast',
    label: 'Cerast Intelligence',
    description:
      'OSINT domain exposure search - find exposed paths, staging environments, and misconfigurations across observed domains.',
    sectionLabel: 'Threat Intel',
    group: 'threatintel',
    keywords: ['cerast', 'domain', 'exposure', 'osint', 'staging', 'misconfiguration', 'paths', 'intelligence'],
  },
  {
    path: '/threatintel/external/threatmon',
    label: 'ThreatMon Infostealer',
    description:
      'Search stolen credentials, infected devices, and exposed identities linked to a domain via ThreatMon Infostealer Intelligence.',
    sectionLabel: 'Threat Intel',
    group: 'threatintel',
    keywords: ['threatmon', 'infostealer', 'stealer', 'credentials', 'compromised', 'malware', 'intelhub'],
  },
  // OSINT investigation tools
  {
    path: '/osint',
    label: 'OSINT Hub',
    description: 'Central hub for OSINT investigation tools.',
    sectionLabel: 'OSINT',
    group: 'osint',
    keywords: ['osint', 'investigation', 'tools', 'hub', 'overview'],
  },
  {
    path: '/osint/domain',
    label: 'Domain Investigation',
    description: 'Investigate domains - WHOIS, DNS, certificates, and reputation.',
    sectionLabel: 'OSINT',
    group: 'osint',
    keywords: ['domain', 'whois', 'dns', 'certificate', 'reputation', 'investigation'],
  },
  {
    path: '/osint/ip',
    label: 'IP Investigation',
    description: 'Investigate IP addresses - geolocation, ASN, reputation, and threat intelligence.',
    sectionLabel: 'OSINT',
    group: 'osint',
    keywords: ['ip', 'address', 'geolocation', 'asn', 'reputation', 'threat'],
  },
  {
    path: '/osint/username',
    label: 'Username OSINT',
    description: 'Search for usernames across platforms and forums.',
    sectionLabel: 'OSINT',
    group: 'osint',
    keywords: ['username', 'handle', 'social', 'forum', 'search'],
  },
  {
    path: '/osint/email',
    label: 'Email Investigation',
    description: 'Investigate email addresses - breach data, accounts, and identity.',
    sectionLabel: 'OSINT',
    group: 'osint',
    keywords: ['email', 'breach', 'account', 'identity', 'investigation'],
  },
  {
    path: '/osint/phone',
    label: 'Phone Investigation',
    description: 'Investigate phone numbers - carrier, location, and reputation.',
    sectionLabel: 'OSINT',
    group: 'osint',
    keywords: ['phone', 'number', 'carrier', 'location', 'reputation'],
  },
  {
    path: '/osint/recon',
    label: 'Recon Toolkit',
    description: 'Reconnaissance toolkit for OSINT gathering and surface mapping.',
    sectionLabel: 'OSINT',
    group: 'osint',
    keywords: ['recon', 'reconnaissance', 'surface', 'mapping', 'toolkit'],
  },
  {
    path: '/osint/dns',
    label: 'DNS Investigation',
    description: 'DNS lookup and investigation - records, resolution, and history.',
    sectionLabel: 'OSINT',
    group: 'osint',
    keywords: ['dns', 'lookup', 'record', 'resolution', 'history'],
  },
  {
    path: '/osint/subdomain',
    label: 'Subdomain Discovery',
    description: 'Discover subdomains for a domain - enumeration and analysis.',
    sectionLabel: 'OSINT',
    group: 'osint',
    keywords: ['subdomain', 'enumeration', 'discovery', 'domain'],
  },
  {
    path: '/osint/whois',
    label: 'WHOIS History',
    description: 'Historical WHOIS records and ownership tracking.',
    sectionLabel: 'OSINT',
    group: 'osint',
    keywords: ['whois', 'history', 'ownership', 'record', 'domain'],
  },
];

/* ------------------------------------------------------------------ */
/*  2. DFIR tools                                                     */
/* ------------------------------------------------------------------ */

const DFIR_PAGES: readonly PageEntry[] = [
  // Overview
  {
    path: '/dfir/catalog',
    label: 'DFIR Catalog',
    description: 'Every DFIR tool, searchable, grouped by category.',
    sectionLabel: 'DFIR · Overview',
    group: 'dfir',
    keywords: ['catalog', 'directory', 'browse', 'all tools', 'overview'],
  },
  // Triage / dispatcher
  {
    path: '/dfir',
    label: 'DFIR Dashboard',
    description: 'DFIR landing - paste-an-IOC dispatcher, recent tools, and quick pivots.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
    keywords: ['home', 'landing'],
  },
  {
    path: '/dfir/phishing',
    label: 'Phishing Analyzer',
    description: 'Paste a URL or raw email and extract sender, links, attachments, and brand-impersonation signals.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
    keywords: ['phish', 'email', 'smtp', 'message'],
  },
  {
    path: '/dfir/email-defense',
    label: 'Email Defense',
    description: 'SPF / DKIM / DMARC analyzer, header parsing, and authentication-failure reporting.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
    keywords: ['spf', 'dkim', 'dmarc', 'arc', 'email', 'auth'],
  },
  {
    path: '/dfir/email-rep',
    label: 'Email Reputation',
    description: 'Sender domain & IP reputation across blocklists and email-security vendors.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
  },
  {
    path: '/dfir/email-osnit',
    label: 'Email OSINT Profile',
    description: 'Build digital identity from email - GitHub, Gravatar, breach exposure, reputation, DNS, PGP.',
    sectionLabel: 'DFIR · OSINT',
    group: 'dfir',
  },
  {
    path: '/dfir/eml',
    label: 'EML Extractor',
    description: 'Parse a .eml file, extract headers, body, attachments, and IOCs.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
  },
  {
    path: '/dfir/dmarc-analyzer',
    label: 'DMARC Analyzer',
    description: 'DMARC record lookup, alignment checks, and reporting policy breakdown.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
    keywords: ['dmarc', 'email', 'auth'],
  },
  {
    path: '/dfir/domain-investigator',
    label: 'Domain Investigator (deep)',
    description: 'Deep-dive domain analysis - nameserver history, IP neighbors, and SSL SAN pivots.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
  },
  {
    path: '/dfir/medusa-scan',
    label: 'Medusa Scanner',
    description:
      'Client-side code scanner - secrets detection (21 issuer types: Anthropic, OpenAI, PyPI, GitHub PATs, AWS, GCP, Stripe, Slack…), SAST (injection, XSS, SSRF, deserialization), and AI security (prompt injection, data exfiltration, tool shadowing). Paste code or scan files locally.',
    sectionLabel: 'DFIR · Detection',
    group: 'dfir',
    keywords: ['medusa', 'scanner', 'secrets', 'sast', 'ai-security', 'prompt-injection', 'leaked-keys', 'code-audit'],
  },
  {
    path: '/dfir/url-preview',
    label: 'URL Preview',
    description: 'Sandboxed URL preview - server-rendered screenshot and meta extraction.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
  },
  {
    path: '/dfir/exposure',
    label: 'Exposure Scan',
    description: 'External attack-surface scan - open ports, exposed services, and ASN neighbors.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
  },
  {
    path: '/dfir/exposed-host',
    label: 'Exposed Host',
    description: 'Investigate a single exposed host - services, banners, and CVE candidates.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
  },
  {
    path: '/dfir/threat-graph',
    label: 'Threat Graph',
    description: 'Interactive graph of indicators, actors, and campaigns - pivot by clicking a node.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
  },
  {
    path: '/dfir/attack-navigator',
    label: 'ATT&CK Navigator',
    description: 'MITRE ATT&CK layer editor - annotate techniques, color by coverage, export as JSON.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
    keywords: ['mitre', 'attack', 'navigator', 'ttp'],
  },
  {
    path: '/dfir/kill-chain',
    label: 'Kill Chain',
    description: 'Lockheed Martin cyber kill-chain view - annotate, score, and pivot.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
  },
  {
    path: '/dfir/diamond',
    label: 'Diamond Model',
    description: 'Diamond Model of intrusion analysis - adversary, infrastructure, capability, victim.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
  },
  {
    path: '/dfir/atlas',
    label: 'MITRE ATLAS',
    description: 'MITRE ATLAS matrix for AI/ML threats - annotated view of adversary techniques.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
    keywords: ['ai', 'ml', 'llm', 'atlas', 'mitre'],
  },
  {
    path: '/dfir/owasp',
    label: 'OWASP',
    description: 'OWASP Top 10 and supporting references - web, API, and LLM threat views.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
  },
  {
    path: '/dfir/lolbins',
    label: 'LOLBins',
    description: 'Living-off-the-land binaries - catalog of signed Microsoft tools abused by attackers.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
    keywords: ['lolbin', 'lolbas', 'living off the land'],
  },
  {
    path: '/dfir/lots',
    label: 'Living Off Trusted Sites',
    description: 'Legitimate domains attackers abuse for phishing, C2, exfiltration, and downloads (LOTS Project).',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
    keywords: ['lots', 'trusted sites', 'c2', 'phishing domains'],
  },
  {
    path: '/dfir/malapi',
    label: 'MalAPI',
    description: 'Windows APIs abused by attackers - mapped to attack categories with library and MS docs links.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
    keywords: ['winapi', 'malapi', 'windows api', 'imports'],
  },
  {
    path: '/dfir/car',
    label: 'MITRE CAR',
    description: 'Cyber Analytics Repository - validated detection analytics mapped to ATT&CK techniques.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
    keywords: ['car', 'cyber analytics repository', 'detections'],
  },
  {
    path: '/dfir/capec',
    label: 'MITRE CAPEC',
    description: 'Attack patterns - how adversaries exploit weaknesses, with CWE and ATT&CK cross-references.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
    keywords: ['capec', 'attack patterns', 'cwe'],
  },
  {
    path: '/dfir/hijacklibs',
    label: 'HijackLibs',
    description: 'DLL hijacking candidates - DLLs abusable for sideloading with known vulnerable executables.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
    keywords: ['hijacklibs', 'dll sideloading', 'dll hijacking', 't1574'],
  },
  {
    path: '/dfir/veris',
    label: 'VERIS Taxonomy',
    description: 'Incident taxonomy - standard Actor/Action/Asset/Attribute vocabulary for coding incidents.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
    keywords: ['veris', 'taxonomy', 'incident classification', '4a'],
  },
  {
    path: '/dfir/engage',
    label: 'MITRE Engage',
    description: 'Adversary engagement - deception and denial approaches across Prepare/Engage/Understand.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
    keywords: ['engage', 'deception', 'honeypot', 'adversary engagement'],
  },
  {
    path: '/dfir/prompt-injection',
    label: 'Prompt Injection',
    description: 'Test prompts for injection, jailbreak, and data exfiltration across common LLM patterns.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
    keywords: ['llm', 'ai', 'injection', 'jailbreak'],
  },
  {
    path: '/dfir/pi-taxonomy',
    label: 'PI Taxonomy',
    description: 'Arcanum Prompt Injection Taxonomy - 172 classified attack nodes for AI red teaming.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
    keywords: ['llm', 'ai', 'injection', 'taxonomy', 'red-team', 'attack', 'prompt'],
  },
  {
    path: '/dfir/zero-trust-ai-agents',
    label: 'Zero-Trust AI Agents',
    description: 'Threat model and reference architecture for zero-trust LLM agents.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
    keywords: ['ai', 'llm', 'agent', 'zero trust'],
  },
  {
    path: '/dfir/mcp-audit',
    label: 'MCP Audit',
    description:
      'Audit a Model Context Protocol server config for tool poisoning, exfiltration, and over-permissioning.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
    keywords: ['mcp', 'ai', 'llm', 'agent'],
  },
  {
    path: '/dfir/nhi',
    label: 'Non-Human Identity',
    description: 'Inventory and risk-score non-human identities - service accounts, tokens, OAuth apps.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
    keywords: ['nhi', 'service account', 'identity'],
  },
  {
    path: '/dfir/agent-suite',
    label: 'Agent Suite',
    description: 'AI agent investigation - tool-call analysis, observable enrichment, and attack-surface mapping.',
    sectionLabel: 'DFIR · AI Security',
    group: 'dfir',
    keywords: ['agent', 'investigator', 'enrich', 'map', 'ai', 'tool calls', 'exfil'],
  },
  {
    path: '/dfir/sophon',
    label: 'Sophon Workbench',
    description:
      'Authorized, evidence-backed security testing agent - task profiles, mission scope, Main/Planner/Worker trace and review.',
    sectionLabel: 'DFIR · AI Security',
    group: 'dfir',
    keywords: ['sophon', 'workbench', 'authorized test', 'mission scope', 'planner', 'worker', 'evidence'],
  },
  {
    path: '/dfir/blue-team-tools',
    label: 'BlueTeam-Tools',
    description:
      'Metadata-only directory of 75 blue-team tools across 13 categories — detection, threat hunting, forensics and incident response.',
    sectionLabel: 'DFIR · Tool Catalog',
    group: 'dfir',
    keywords: ['blue team', 'detection', 'threat hunting', 'forensics', 'incident response', 'tool catalog'],
  },
  {
    path: '/dfir/prtf',
    label: 'PRTF',
    description:
      'Physical Red Team Framework — 108 techniques in 9 tactics, mirrored from redteam.vip under CC BY 4.0.',
    sectionLabel: 'DFIR · Reference',
    group: 'dfir',
    keywords: ['prtf', 'physical security', 'red team', 'lockpicking', 'social engineering', 'taxonomy'],
  },
  {
    path: '/dfir/phishops',
    label: 'PhishOps',
    description: 'Phishing response runbook - extract, enrich, block, and notify in one workspace.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
  },
  {
    path: '/dfir/phishbook',
    label: 'Phishbook',
    description: 'Phishing case notebook - track per-incident pivots, decisions, and follow-ups.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
  },
  {
    path: '/dfir/copilot',
    label: 'DFIR Copilot',
    description: 'Conversational DFIR assistant - ask follow-up questions, summarize IOCs, draft pivots.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
    keywords: ['ai', 'assistant', 'chat'],
  },
  {
    path: '/dfir/orkl',
    label: 'ORKL Library Search',
    description:
      'Search the ORKL open-source threat intelligence library - reports, threat actors, CVEs from hundreds of sources.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
    keywords: ['orkl', 'threat intelligence', 'library', 'cti', 'reports'],
  },
  {
    path: '/dfir/dashboard',
    label: 'DFIR Dashboard (alias)',
    description: 'Alias for the DFIR landing page.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
  },
  // Investigate / enrich
  {
    path: '/dfir/estate',
    label: 'External Estate',
    description: 'ASN ownership and announced address space - the internet-facing footprint.',
    sectionLabel: 'CRUCIBLE · Asset & Attack Surface',
    group: 'dfir',
  },
  {
    path: '/dfir/asset-intel',
    label: 'Asset Intel',
    description: 'Per-asset intelligence - owner, exposure score, recent events.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
  },
  {
    path: '/dfir/report-ingest',
    label: 'Report Ingest',
    description: 'Paste a threat report and auto-extract IOCs, TTPs, and entities.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
  },
  {
    path: '/dfir/report-hub',
    label: 'Report Hub',
    description:
      'Analyze external reports and compose investigation reports - AI summarisation, IOC extraction, MITRE mapping, PDF/DOCX export.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
    keywords: ['report', 'analyzer', 'composer', 'ioc', 'mitre', 'stix', 'pdf', 'docx'],
  },
  {
    path: '/dfir/extract',
    label: 'IOC Extractor',
    description: 'Bulk IOC extraction from text - regex + parser for IPv4, IPv6, hashes, URLs, emails, CVEs.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
  },
  {
    path: '/dfir/traceix',
    label: 'Traceix Hash Lookup',
    description: 'SHA-256 file hash AV/reputation lookup via traceix.com (PCEF).',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
  },
  {
    path: '/dfir/nhi-scan',
    label: 'NHI Scanner',
    description:
      'Inventory and risk-tier non-human & agent identities (service accounts, API keys, OAuth apps, workload identities, AI agents) against the OWASP NHI Top 10 - deterministic Tier 1-4 floor-tier rules with evidence and least-privilege remediation.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
    keywords: ['nhi', 'non-human identity', 'agent', 'service account', 'api key', 'owasp', 'tier', 'risk', 'iam'],
  },
  {
    path: '/dfir/url-risk',
    label: 'URL Risk Analyzer',
    description:
      'Multi-source URL risk score - static signals plus VirusTotal, Google Safe Browsing, URLScan, AbuseIPDB and WHOIS-age correlation (IntelX Phishing Intelligence Framework port).',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
  },
  {
    path: '/dfir/whoxy',
    label: 'Whoxy Reverse WHOIS',
    description: 'Reverse WHOIS lookup via whoxy.com - find domains by email, owner name, company, or keyword.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
  },
  {
    path: '/dfir/intelx',
    label: 'IntelligenceX Search',
    description:
      'Leaked data + phonebook search via IntelligenceX - emails, domains, BTC, IBANs, paste sites, breach archives.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
    keywords: ['intelx', 'leak', 'breach', 'phonebook', 'email', 'domain', 'btc', 'iban', 'paste'],
  },
  {
    path: '/dfir/truecaller',
    label: 'Truecaller Lookup',
    description: 'Reverse phone lookup via Truecaller - caller name, carrier, spam score, and location data.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
    keywords: ['truecaller', 'phone', 'reverse', 'caller', 'spam', 'carrier', 'lookup'],
  },
  {
    path: '/dfir/winreg',
    label: 'Windows Registry Artifacts',
    description: '292 registry forensic artifacts across 16 categories, mapped to MITRE ATT&CK.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
  },
  {
    path: '/dfir/sigbase',
    label: 'Signature-Base YARA + IOCs',
    description:
      'Neo23x0 signature-base - 746 YARA rule files (5,784 rules) + 4 IOC lists (hashes, C2, filenames, keywords), DRL 1.1.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
    keywords: ['yara', 'ioc', 'signature', 'rule', 'hash', 'c2', 'loki', 'thor'],
  },
  {
    path: '/dfir/ioc-investigate',
    label: 'IOC Investigate',
    description: 'Full investigative flow for an indicator - enrichment, history, related campaigns.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
  },
  {
    path: '/dfir/cve',
    label: 'CVE Lookup',
    description: 'Single-CVE detail - description, CVSS, affected products, KEV status, exploits.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
    keywords: ['cve', 'vuln', 'vulnerability'],
  },
  {
    path: '/dfir/cve-prioritizer',
    label: 'CVE Prioritizer',
    description: 'Rank CVEs by exploitability, exposure, and asset criticality.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
  },
  {
    path: '/dfir/cloudtrail-triage',
    label: 'CloudTrail Triage',
    description: 'Triage suspicious AWS CloudTrail events - root usage, IAM changes, console logins.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
    keywords: ['aws', 'cloud', 'iam'],
  },
  {
    path: '/dfir/iam-hub',
    label: 'IAM & RBAC Hub',
    description: 'Cloud identity analysis - AWS, GCP, Azure, and Kubernetes RBAC policy analyzers.',
    sectionLabel: 'DFIR · Cloud',
    group: 'dfir',
    keywords: ['iam', 'rbac', 'aws', 'gcp', 'azure', 'k8s', 'kubernetes', 'privilege', 'escalation'],
  },
  {
    path: '/dfir/sg-analyzer',
    label: 'Security Group Analyzer',
    description: 'AWS security-group diff - find open rules, shadowed rules, and risky ingress.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
  },
  {
    path: '/dfir/username-investigator',
    label: 'Username Investigator',
    description: 'Enumerate a username across 200+ platforms - first/last seen, profile pivots.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
  },
  {
    path: '/dfir/socmint',
    label: 'SOCMINT',
    description: 'Social-media intelligence - extract profile data, posts, and pivots.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
    keywords: ['social', 'twitter', 'x', 'instagram'],
  },
  {
    path: '/dfir/phone-hub',
    label: 'Phone Intelligence',
    description: 'Phone number OSINT - carrier lookup, line type, breach presence, and AI-powered risk scoring.',
    sectionLabel: 'DFIR · OSINT',
    group: 'dfir',
    keywords: ['phone', 'osint', 'carrier', 'intel', 'risk'],
  },
  {
    path: '/dfir/image-intel',
    label: 'Image Intelligence',
    description: 'Image analysis - reverse search, perceptual fingerprinting, and OCR screenshot intelligence.',
    sectionLabel: 'DFIR · OSINT',
    group: 'dfir',
    keywords: ['image', 'reverse', 'fingerprint', 'phash', 'dhash', 'screenshot', 'ocr'],
  },
  {
    path: '/dfir/exif',
    label: 'EXIF Parser',
    description: 'Extract EXIF / XMP / IPTC metadata from an image - camera, GPS, software.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
  },
  {
    path: '/dfir/ct-monitor',
    label: 'CT Monitor',
    description: 'Live certificate-transparency monitor for watched domains.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
  },
  {
    path: '/dfir/breach',
    label: 'Breach Lookup',
    description: 'Look up credentials (email / username) across public breach corpora.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
    keywords: ['leak', 'credential', 'hibp'],
  },
  {
    path: '/dfir/open-directory',
    label: 'Open Directory',
    description: 'Discover open directories and exposed file listings on a host.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
    keywords: ['directory', 'listing', 'exposure'],
  },
  {
    path: '/dfir/brand-impersonation',
    label: 'Brand Impersonation',
    description: 'Monitor brand-impersonation domains - punycode, homoglyphs, and TLD variants.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
  },
  {
    path: '/dfir/crypto-tracer',
    label: 'Crypto Trace (alias)',
    description: 'Alias for the Crypto Tracer.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
  },
  {
    path: '/dfir/osint-mapper',
    label: 'OSINT Mapper',
    description: 'Map OSINT collection across a target - entities, sources, and gaps.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
  },
  {
    path: '/dfir/jwt',
    label: 'JWT Inspector',
    description: 'Decode, verify, and forge JWT tokens - header / payload / signature view.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
    keywords: ['json web token', 'jwt', 'token'],
  },
  {
    path: '/dfir/codec',
    label: 'Codec Hub',
    description: 'Decode and encode across base64, hex, URL, rot13, zlib, gzip with auto-detection.',
    sectionLabel: 'DFIR · File Analysis',
    group: 'dfir',
    keywords: ['decode', 'encode', 'base64', 'hex', 'url', 'rot13', 'zlib', 'gzip'],
  },
  {
    path: '/dfir/hex-workbench',
    label: 'Hex Workbench',
    description:
      'Browser-side hex viewer for artifact triage - inspect bytes, search hex/ASCII, jump to offsets, magic-byte family detection + entropy.',
    sectionLabel: 'DFIR · File Analysis',
    group: 'dfir',
    keywords: ['hex', 'binary', 'viewer', 'bytes', 'entropy', 'magic bytes', 'offset', 'artifact'],
  },
  {
    path: '/dfir/punycode',
    label: 'Punycode',
    description: 'Convert and inspect punycode / IDN domains - spot homoglyph attacks.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
  },
  {
    path: '/dfir/hash-calc',
    label: 'Hash Calculator',
    description: 'MD5 / SHA-1 / SHA-256 / SHA-512 / SSDEEP / TLSH for a file or text.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
    keywords: ['hash', 'md5', 'sha1', 'sha256'],
  },
  {
    path: '/dfir/timestamp',
    label: 'Timestamp Converter',
    description: 'Convert epoch, ISO, and human timestamps across timezones - useful for log normalization.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
  },

  // Detection / response
  {
    path: '/dfir/rule-converter',
    label: 'Rule Converter',
    description: 'Convert detection rules between Sigma / Splunk SPL / Elastic KQL / Microsoft KQL.',
    sectionLabel: 'DFIR · Detection',
    group: 'dfir',
    keywords: ['sigma', 'spl', 'kql', 'elastic', 'convert'],
  },
  {
    path: '/dfir/sigma-convert',
    label: 'Sigma Convert',
    description: 'Alias for the Rule Converter (Sigma target).',
    sectionLabel: 'DFIR · Detection',
    group: 'dfir',
  },
  {
    path: '/dfir/detection-lab',
    label: 'Detection Lab',
    description: 'Sandbox detection rules - pre-built lab with sample telemetry to test against.',
    sectionLabel: 'DFIR · Detection',
    group: 'dfir',
  },
  {
    path: '/dfir/yara-workbench',
    label: 'YARA Workbench',
    description: 'YARA rule workbench - multi-rule composition, test harness, and false-positive triage.',
    sectionLabel: 'DFIR · Detection',
    group: 'dfir',
    keywords: ['yara'],
  },
  {
    path: '/dfir/osv-scan',
    label: 'OSV Scan',
    description: 'Scan a project dependency list (package-lock, requirements, etc.) against OSV.',
    sectionLabel: 'DFIR · Detection',
    group: 'dfir',
    keywords: ['osv', 'sca', 'dependency', 'vuln'],
  },
  {
    path: '/dfir/terraform-scan',
    label: 'Terraform Scanner',
    description: 'Scan Terraform plans / state for misconfigurations and security risks.',
    sectionLabel: 'DFIR · Detection',
    group: 'dfir',
    keywords: ['iac', 'tf', 'cloud', 'misconfig'],
  },
  {
    path: '/dfir/secret-scan',
    label: 'Secret Scanner',
    description: 'Scan a file or repo for leaked credentials - AWS, GCP, GitHub, generic tokens.',
    sectionLabel: 'DFIR · Detection',
    group: 'dfir',
    keywords: ['secret', 'leak', 'token', 'credential'],
  },
  {
    path: '/dfir/openapi-audit',
    label: 'OpenAPI Audit',
    description: 'Audit an OpenAPI / Swagger spec for security issues - broken auth, missing scopes.',
    sectionLabel: 'DFIR · Detection',
    group: 'dfir',
    keywords: ['openapi', 'swagger', 'api'],
  },
  {
    path: '/dfir/graphql-audit',
    label: 'GraphQL Audit',
    description: 'Audit a GraphQL schema - introspection, depth limits, cost analysis.',
    sectionLabel: 'DFIR · Detection',
    group: 'dfir',
    keywords: ['graphql', 'api'],
  },
  {
    path: '/dfir/sec-headers-live',
    label: 'Live Security Headers',
    description:
      'Third-party live HTTP security-headers scan via IntoDNS.ai - HSTS, CSP, X-Frame-Options, plus ready-to-paste Nginx/Apache/Caddy/Cloudflare configs.',
    sectionLabel: 'DFIR · Detection',
    group: 'dfir',
    keywords: ['security', 'headers', 'hsts', 'csp', 'live', 'scan', 'intodns'],
  },
  {
    path: '/dfir/stix-builder/b/:bundleId',
    label: 'STIX Bundle',
    description: 'Edit an existing STIX 2.1 bundle - loaded by bundle id.',
    sectionLabel: 'DFIR · Detection',
    group: 'dfir',
    keywords: ['stix'],
  },
  {
    path: '/dfir/stix-workbench',
    label: 'STIX Workbench',
    description: 'STIX workbench - multi-bundle workspace, diff, merge, and export.',
    sectionLabel: 'DFIR · Detection',
    group: 'dfir',
    keywords: ['stix'],
  },
  {
    path: '/dfir/stealer-parser',
    label: 'Stealer Log Parser',
    description: 'Parse stealer-log dumps (RedLine, Raccoon, Lumma, Meta) into structured rows.',
    sectionLabel: 'DFIR · Detection',
    group: 'dfir',
    keywords: ['stealer', 'redline', 'lumma', 'raccoon', 'meta'],
  },
  {
    path: '/dfir/infostealer-intel',
    label: 'Infostealer Intelligence',
    description:
      'Hudson Rock Cavalier - search compromised credentials, domain exposure, and infection analysis from 30M+ infostealer-infected machines.',
    sectionLabel: 'DFIR · Detection',
    group: 'dfir',
    keywords: ['infostealer', 'hudsonrock', 'cavalier', 'credentials', 'stealer', 'compromised', 'breach'],
  },
  {
    path: '/dfir/ir-playbooks',
    label: 'IR Playbooks',
    description: 'Incident-response playbooks - step-by-step, with role assignments and exit criteria.',
    sectionLabel: 'DFIR · Detection',
    group: 'dfir',
  },

  // Forensics
  {
    path: '/dfir/linux-triage',
    label: 'Linux Triage',
    description: 'Linux host triage checklist - volatile data, persistence, logs, network.',
    sectionLabel: 'DFIR · Forensics',
    group: 'dfir',
  },
  {
    path: '/dfir/log-parser',
    label: 'Log Parser',
    description: 'Parse and normalize a log file - extract events, IOCs, and timelines.',
    sectionLabel: 'DFIR · Forensics',
    group: 'dfir',
  },
  {
    path: '/dfir/web-log',
    label: 'Web Log Analyzer',
    description: 'Web server log analyzer - top IPs, error rates, suspicious paths, and UA pivots.',
    sectionLabel: 'DFIR · Forensics',
    group: 'dfir',
  },
  {
    path: '/dfir/pcap-triage',
    label: 'PCAP Triage',
    description: 'PCAP triage - quick statistics, top talkers, DNS resolutions, and exported objects.',
    sectionLabel: 'DFIR · Forensics',
    group: 'dfir',
    keywords: ['pcap', 'packet', 'network'],
  },
  {
    path: '/dfir/registry-hive',
    label: 'Registry Hive',
    description: 'Windows registry hive parser - recent docs, USB history, shellbags, services.',
    sectionLabel: 'DFIR · Forensics',
    group: 'dfir',
  },
  {
    path: '/dfir/prefetch',
    label: 'Prefetch Analyzer',
    description: 'Windows Prefetch parser - execution history with run count and timestamps.',
    sectionLabel: 'DFIR · Forensics',
    group: 'dfir',
  },
  {
    path: '/dfir/procedure-extract',
    label: 'Procedure Extraction',
    description: 'Threat report to reviewed x-procedure STIX bundles with Attack-Flow sequencing.',
    sectionLabel: 'DFIR · Forensics',
    group: 'dfir',
  },
  {
    path: '/dfir/evtx',
    label: 'EVTX Parser',
    description: 'Windows EVTX parser - filter by channel, event id, and time range.',
    sectionLabel: 'DFIR · Forensics',
    group: 'dfir',
    keywords: ['evtx', 'windows', 'event log'],
  },
  {
    path: '/dfir/plist-protobuf',
    label: 'Plist / Protobuf',
    description: 'Parse Apple plist and Protobuf payloads - useful for iOS backup analysis.',
    sectionLabel: 'DFIR · Forensics',
    group: 'dfir',
  },
  {
    path: '/dfir/ios-backup',
    label: 'iOS Backup Explorer',
    description: 'iOS backup explorer - per-app data, keychain, and sqlite databases.',
    sectionLabel: 'DFIR · Forensics',
    group: 'dfir',
  },
  {
    path: '/dfir/mobile-sqlite',
    label: 'Mobile SQLite',
    description: 'Alias for the SQLite Explorer - useful for mobile backups.',
    sectionLabel: 'DFIR · Forensics',
    group: 'dfir',
  },
  {
    path: '/dfir/sqlite',
    label: 'SQLite Explorer',
    description: 'SQLite database browser - schemas, rows, and BLOB export.',
    sectionLabel: 'DFIR · Forensics',
    group: 'dfir',
  },
  {
    path: '/dfir/apk-analyzer',
    label: 'APK Analyzer',
    description: 'Android APK analyzer - manifest, permissions, components, and code risk.',
    sectionLabel: 'DFIR · Forensics',
    group: 'dfir',
    keywords: ['apk', 'android', 'mobile'],
  },
  {
    path: '/dfir/powershell-deobf',
    label: 'PowerShell Deobfuscator',
    description: 'Deobfuscate PowerShell - decode base64, XOR, string reversal, and Invoke-Expression.',
    sectionLabel: 'DFIR · Forensics',
    group: 'dfir',
    keywords: ['powershell', 'deobfuscate', 'obfuscation'],
  },
  {
    path: '/dfir/powershell-analyzer',
    label: 'PowerShell Security Analyzer',
    description:
      'Static analyze a PowerShell script for malicious indicators - signatures, MITRE ATT&CK mapping, IOC extraction, obfuscation scoring, risk score.',
    sectionLabel: 'DFIR · Forensics',
    group: 'dfir',
    keywords: ['powershell', 'analyzer', 'malware', 'obfuscation', 'ioc', 'mitre', 'script'],
  },
  {
    path: '/dfir/malware-analyzer',
    label: 'Malware Analyzer',
    description: 'Static + dynamic malware analysis - strings, imports, behavior, and pivots.',
    sectionLabel: 'DFIR · Forensics',
    group: 'dfir',
  },
  {
    path: '/dfir/malware-sandbox',
    label: 'Sandbox Integration',
    description: 'Integrate external sandboxes (ANY.RUN, Hybrid-Analysis, Cuckoo) for detonation.',
    sectionLabel: 'DFIR · Forensics',
    group: 'dfir',
  },

  // AI assistants + blocklists + privacy + tools hub
  {
    path: '/dfir/ai-suite',
    label: 'AI Suite',
    description:
      'AI-assisted investigation - incident summarisation, query generation, timeline reconstruction, malware briefing, and IOC verdicts.',
    sectionLabel: 'DFIR · AI',
    group: 'dfir',
    keywords: ['ai', 'insight', 'querycraft', 'chrono', 'malbrief', 'verdikt', 'llm', 'copilot'],
  },
  {
    path: '/dfir/blocklists',
    label: 'Blocklists',
    description: 'Curated blocklists - IP, domain, URL - exportable for SIEM, EDR, firewall.',
    sectionLabel: 'DFIR · Operations',
    group: 'dfir',
  },
  {
    path: '/dfir/privacy-hub',
    label: 'Privacy Hub',
    description: 'Privacy hub - GDPR / CCPA / data-subject-request workflows and templates.',
    sectionLabel: 'DFIR · Compliance',
    group: 'dfir',
  },
  {
    path: '/dfir/dlp-scan',
    label: 'DLP Scan',
    description: 'Data-loss-prevention scan - find sensitive data in files, repos, and storage.',
    sectionLabel: 'DFIR · Compliance',
    group: 'dfir',
    keywords: ['dlp', 'data', 'pii'],
  },
  {
    path: '/dfir/data-classification',
    label: 'Data Classification',
    description: 'Classify a dataset by sensitivity - public, internal, confidential, restricted.',
    sectionLabel: 'DFIR · Compliance',
    group: 'dfir',
  },
  {
    path: '/dfir/grc',
    label: 'GRC',
    description: 'Governance, risk, and compliance - control mapping, evidence collection, and audits.',
    sectionLabel: 'DFIR · Compliance',
    group: 'dfir',
  },
  {
    path: '/dfir/vuln-toolkit',
    label: 'Vulnerability Toolkit',
    description: 'Curated vulnerability toolkit - exploitation references, lab environments, and reports.',
    sectionLabel: 'DFIR · Detection',
    group: 'dfir',
  },
  {
    path: '/dfir/briefings',
    label: 'Briefings',
    description: 'DFIR briefings - daily / weekly tactical digests, threat-landscape reports.',
    sectionLabel: 'DFIR · Operations',
    group: 'dfir',
  },
  {
    path: '/dfir/briefings/:slug',
    label: 'Briefing',
    description: 'A single DFIR briefing - narrative, IOCs, and detection logic.',
    sectionLabel: 'DFIR · Operations',
    group: 'dfir',
  },
  {
    path: '/dfir/host',
    label: 'Host alias',
    description: 'Alias - redirects to the Asset Intel page.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
  },

  {
    path: '/dfir/c/:cat',
    label: 'DFIR Hub',
    description:
      'A per-hub category landing for the DFIR area - ioc-triage, malware, file-analysis, artifacts, domain-network, asset-attack, email, identity-osint, vuln, detection, stix-taxii, cloud, ai-security, api, copilot, reports, dark-web, grc.',
    sectionLabel: 'DFIR · Hub',
    group: 'dfir',
    keywords: ['hub', 'category', 'pillar'],
  },
  {
    path: '/dfir/wifi-investigation',
    label: 'Wi-Fi Investigation',
    description: 'Investigate a BSSID (MAC) or SSID (network name) - WiGLE lookup, MAC vendor, search pivots.',
    sectionLabel: 'DFIR · Network & Domain',
    group: 'dfir',
    keywords: ['wifi', 'wireless', 'bssid', 'ssid', 'wigle', 'mac'],
  },
  {
    path: '/dfir/detection-chokepoints',
    label: 'Detection Chokepoints',
    description:
      'Invariant detection points in attack chains - prerequisites attackers cannot bypass, mapped to MITRE ATT&CK.',
    sectionLabel: 'DFIR · Detection',
    group: 'dfir',
    keywords: ['chokepoint', 'detection', 'mitre', 'attack', 'kill-chain', 'invariant'],
  },
  {
    path: '/dfir/long-watch',
    label: 'The Long Watch - Org Cyber Attack Sim',
    description:
      'Interactive browser-based network defense simulation with 3 scenarios - attack surface, phishing & identity, ransomware kill chain.',
    sectionLabel: 'DFIR · Detection',
    group: 'dfir',
    keywords: ['simulation', 'long-watch', 'defense', 'ransomware', 'phishing', 'attack-surface', 'kill-chain'],
  },
  {
    path: '/dfir/attack-surface',
    label: 'Attack Surface - SSL-VPN CVE Model',
    description:
      'Simulate SSL-VPN exploitation across 8 years with 4 CVEs, 6 defensive controls, and probabilistic modeling.',
    sectionLabel: 'DFIR · Simulation',
    group: 'dfir',
    keywords: ['simulation', 'ssl-vpn', 'cve', 'fortinet', 'exploitation', 'attack-surface', 'long-watch'],
  },
  {
    path: '/dfir/subdomain-takeover',
    label: 'Subdomain Takeover Scanner',
    description:
      'Detect dangling CNAMEs pointing to expired or unclaimed third-party services - common attack surface gap.',
    sectionLabel: 'DFIR · Asset',
    group: 'dfir',
    keywords: ['subdomain', 'takeover', 'cname', 'dangling', 'attack-surface', 'recon'],
  },
  {
    path: '/dfir/ransomware-killchain',
    label: 'Ransomware Kill Chain - 15-Stage Intrusion',
    description:
      'Walk through a ransomware intrusion from initial access to encryption - MITRE ATT&CK tagged at every stage.',
    sectionLabel: 'DFIR · Simulation',
    group: 'dfir',
    keywords: ['simulation', 'ransomware', 'kill-chain', 'mitre', 'intrusion', 'long-watch', 'encryption'],
  },
  {
    path: '/dfir/phishing-identity',
    label: 'Phishing & Identity - Inbox Arms Race',
    description:
      '8-year inbox arms race simulation - credential phishing to MFA fatigue to deepfake voice, with progressive defenses.',
    sectionLabel: 'DFIR · Simulation',
    group: 'dfir',
    keywords: ['simulation', 'phishing', 'identity', 'mfa', 'bce', 'aitm', 'deepfake', 'long-watch'],
  },
  {
    path: '/dfir/attack-chains',
    label: 'Attack Chains Hub',
    description:
      'Five major attack chains with mapped chokepoints, threat actors, and cross-chain ecosystem connections.',
    sectionLabel: 'DFIR · Simulation',
    group: 'dfir',
    keywords: [
      'simulation',
      'attack-chains',
      'kill-chain',
      'ransomware',
      'infostealer',
      'aitm',
      'hypervisor',
      'identity',
      'chokepoints',
    ],
  },
  {
    path: '/dfir/attack-chains/ransomware',
    label: 'Ransomware Attack Chain',
    description:
      'BlackBasta, LockBit 3.0, Akira, Alphv/BlackCat, Play mapped against 5 chokepoints with TTP overlap matrix.',
    sectionLabel: 'DFIR · Detection Chokepoints',
    group: 'dfir',
    keywords: ['ransomware', 'kill-chain', 'lockbit', 'blackcat', 'akira', 'encryption', 'service-stop'],
  },
  {
    path: '/dfir/attack-chains/infostealers',
    label: 'Infostealer Attack Chain',
    description:
      'RedLine, LummaC2, Vidar, StealC, Raccoon mapped through distribution, execution, collection, exfiltration, monetization.',
    sectionLabel: 'DFIR · Detection Chokepoints',
    group: 'dfir',
    keywords: ['infostealer', 'lumma', 'redline', 'racoon', 'cookie-theft', 'credential-harvest'],
  },
  {
    path: '/dfir/attack-chains/aitm',
    label: 'AiTM / Phishing Kit Chain',
    description: 'Tycoon 2FA, Evilginx, EvilProxy, Sneaky 2FA, Device Code Flow - MFA bypass via session token theft.',
    sectionLabel: 'DFIR · Detection Chokepoints',
    group: 'dfir',
    keywords: ['aitm', 'mfa-bypass', 'phishing', 'session-theft', 'tycoon', 'evilginx'],
  },
  {
    path: '/dfir/attack-chains/hypervisor',
    label: 'Hypervisor Compromise Chain',
    description: 'BRICKSTORM, UNC3886, Scattered Spider targeting VMware vSphere. 393-day avg dwell time.',
    sectionLabel: 'DFIR · Detection Chokepoints',
    group: 'dfir',
    keywords: ['hypervisor', 'vmware', 'esxi', 'vcenter', 'brickstorm', 'dwell-time'],
  },
  {
    path: '/dfir/attack-chains/identity',
    label: 'AD & Identity Domination Chain',
    description: 'APT29, Storm-0501, Storm-2372 exploiting Kerberos/LDAP/SAML/OAuth protocol invariants.',
    sectionLabel: 'DFIR · Detection Chokepoints',
    group: 'dfir',
    keywords: ['identity', 'active-directory', 'kerberos', 'dcsync', 'golden-ticket', 'entra-id'],
  },
  {
    path: '/dfir/chokepoints/framework',
    label: 'Detection Chokepoints Framework',
    description:
      '6-step chokepoint identification process, Research→Hunt→Analyst maturity model, 4-question validation test.',
    sectionLabel: 'DFIR · Detection Chokepoints',
    group: 'dfir',
    keywords: ['chokepoint', 'framework', 'detection-engineering', 'maturity-model', 'sigma'],
  },
  {
    path: '/dfir/chokepoints/cross-chain',
    label: 'Cross-Chain Ecosystem',
    description: 'How attack chains feed into each other - infostealers fund ransomware, AiTM enables BEC.',
    sectionLabel: 'DFIR · Detection Chokepoints',
    group: 'dfir',
    keywords: ['ecosystem', 'cross-chain', 'infostealer-ransomware', 'aitm-bec', 'credential-pipeline'],
  },
  {
    path: '/dfir/trends/clickfix',
    label: 'ClickFix Delivery Trend',
    description: '25K+ sites crawled, 9 variants tracked. Cradle evolution, evasion acceleration, CDN staging.',
    sectionLabel: 'DFIR · Detection Chokepoints',
    group: 'dfir',
    keywords: ['clickfix', 'clipboard', 'social-engineering', 'lure', 'cradle', 'evasion'],
  },
  {
    path: '/dfir/trends/edge-exploits',
    label: 'Edge Device Exploit Trends',
    description: '15K exploit attempts, 25 decoy types, 40+ CVEs. CitrixBleed 2, SAP, Cisco SD-WAN.',
    sectionLabel: 'DFIR · Detection Chokepoints',
    group: 'dfir',
    keywords: ['edge-exploit', 'citrix', 'cve', 'honeypot', 'firewall', 'vpn'],
  },
  {
    path: '/dfir/trends/masq-infra',
    label: 'Software Impersonation Infrastructure',
    description: 'Favicon-pivot discovery, JS-gated EXE delivery, domain squatting against AI tools.',
    sectionLabel: 'DFIR · Detection Chokepoints',
    group: 'dfir',
    keywords: ['masquerade', 'impersonation', 'brand-abuse', 'favicon', 'domain-squatting'],
  },
  {
    path: '/dfir/ai-threats',
    label: 'AI Threat Landscape',
    description: 'AI-powered threat landscape analysis - trending threats, emerging campaigns, and predictive intel.',
    sectionLabel: 'DFIR · AI',
    group: 'dfir',
    keywords: ['ai', 'threat', 'landscape', 'predictive', 'emerging'],
  },
  {
    path: '/dfir/oss-feeds',
    label: 'OSS Feeds',
    description:
      'Open-source threat intelligence feeds - aggregated from public sources, with quality scoring and categorization.',
    sectionLabel: 'DFIR · Intelligence',
    group: 'dfir',
    keywords: ['oss', 'feeds', 'open-source', 'threat-intel', 'intelligence'],
  },
  {
    path: '/dfir/dfir-ref',
    label: 'DFIR Reference',
    description:
      'Event IDs, memory forensics, browser artifacts, evidence collection phases - practitioner reference for incident response.',
    sectionLabel: 'DFIR · Core DFIR',
    group: 'dfir',
    keywords: ['event ids', 'memory', 'volatility', 'browser', 'evidence', 'forensics', 'reference'],
  },
  {
    path: '/dfir/coc-generator',
    label: 'Chain of Custody Generator',
    description:
      'Build a defensible custody timeline - evidence inventory with hashes, transfer handlers, and timestamps for court-ready documentation.',
    sectionLabel: 'DFIR · Core DFIR',
    group: 'dfir',
    keywords: ['chain of custody', 'evidence', 'forensic', 'timeline', 'court', 'legal'],
  },
  {
    path: '/dfir/cve-risk-matrix',
    label: 'CVE Risk Matrix',
    description:
      'CTI priority score (CVSS + EPSS + KEV + recency) plotted against CVSS - quadrant scatter plot, sortable table, and SSVC-V decisions.',
    sectionLabel: 'DFIR · Vulnerabilities',
    group: 'dfir',
    keywords: ['cve', 'risk', 'matrix', 'scoring', 'epss', 'kev', 'ssvc', 'priority'],
  },
  {
    path: '/dfir/grc-checklists',
    label: 'GRC Checklists',
    description:
      'Control checklists for NIST CSF, ISO 27001, SOC 2, PCI DSS v4, DPDP 2023, CERT-In, SEBI - plus cross-framework mapper.',
    sectionLabel: 'DFIR · GRC',
    group: 'dfir',
    keywords: ['grc', 'checklist', 'nist', 'iso27001', 'soc2', 'pci', 'dpdp', 'cert-in', 'sebi', 'compliance'],
  },
  {
    path: '/dfir/siem-library',
    label: 'SIEM Use-Case Library',
    description: '60 detection use-cases across 16 categories - KQL + SPL starter rules with MITRE ATT&CK mapping.',
    sectionLabel: 'DFIR · Detection Engineering',
    group: 'dfir',
    keywords: ['siem', 'detection', 'kql', 'spl', 'use-case', 'rule', 'mitre'],
  },
  {
    path: '/dfir/hunt-hypotheses',
    label: 'Hunting Hypothesis Library',
    description: '154 hunt hypotheses across 12 MITRE tactics - technique-driven, data-source-aware starter queries.',
    sectionLabel: 'DFIR · Detection Engineering',
    group: 'dfir',
    keywords: ['hunting', 'hypothesis', 'mitre', 'kql', 'spl', 'starter', 'query'],
  },
  {
    path: '/dfir/sysmon-config',
    label: 'Sysmon Config Generator',
    description: 'Build v15 Sysmon XML configs - verbose, baseline, and lean presets with field-level exclude mode.',
    sectionLabel: 'DFIR · Detection Engineering',
    group: 'dfir',
    keywords: ['sysmon', 'xml', 'config', 'detection', 'endpoint', 'windows'],
  },
  {
    path: '/dfir/pqc',
    label: 'Post-Quantum Cryptography',
    description:
      'Algorithm profiles, HNDL threat model, crypto-class readiness assessment, and migration checklist for PQC transition.',
    sectionLabel: 'DFIR · Frameworks',
    group: 'dfir',
    keywords: ['post-quantum', 'pqc', 'nist', 'mlkem', 'ml-dsa', 'slh-dsa', 'hndl', 'crypto'],
  },
  {
    path: '/dfir/cloak',
    label: 'CLOAK — Anonymity Framework',
    description:
      'Concealment Layers for Online Anonymity and Knowledge — tactics, techniques, sub-techniques, and procedures used by adversaries to maintain anonymity.',
    sectionLabel: 'DFIR · Frameworks',
    group: 'dfir',
    keywords: ['cloak', 'anonymity', 'tor', 'privacy', 'obfuscation', 'concealment', 'adversary'],
  },
  {
    path: '/dfir/frameworks/tid-cmm',
    label: 'TID-CMM',
    description: 'Threat Intelligence Development Capability Maturity Model — assess and mature CTI capabilities.',
    sectionLabel: 'DFIR · Frameworks',
    group: 'dfir',
    keywords: ['tid-cmm', 'maturity', 'cti', 'capability'],
  },
  {
    path: '/dfir/frameworks/utiom',
    label: 'UTIOM',
    description: 'Unified Threat Intelligence Operations Model — operational framework for CTI programs.',
    sectionLabel: 'DFIR · Frameworks',
    group: 'dfir',
    keywords: ['utiom', 'operations', 'cti', 'framework'],
  },
];

/* ------------------------------------------------------------------ */
/*  3. Threat Intel                                                   */
/* ------------------------------------------------------------------ */

const THREATINTEL_PAGES: readonly PageEntry[] = [
  // Root + about
  {
    path: '/threatintel',
    label: 'Threat Intel Home',
    description: 'Threat-intel landing - live center, top sources, recent campaigns.',
    sectionLabel: 'Threat Intel · Home',
    group: 'threatintel',
    keywords: ['home', 'landing', 'browse'],
  },
  {
    path: '/radar',
    label: 'Radar',
    description: 'Live internet exposure radar - port, service, and certificate signals across the portfolio.',
    sectionLabel: 'Threat Intel · Adjacent apps',
    group: 'threatintel',
    keywords: ['radar', 'exposure', 'scan', 'internet'],
  },
  {
    path: '/radar/scan/:id',
    label: 'Radar scan results',
    description: 'Per-scan detail view: open ports, certificates, banner grabs, and ASN context for a target.',
    sectionLabel: 'Threat Intel · Adjacent apps',
    group: 'threatintel',
    keywords: ['radar', 'scan', 'result', 'ports', 'certificates', 'banners'],
  },
  {
    path: '/argus',
    label: 'ARGUS',
    description:
      'Nation-state threat intelligence dashboard - 3D globe, actor dossiers, relationship graphs, and live threat feeds.',
    sectionLabel: 'Threat Intel · Adjacent apps',
    group: 'threatintel',
    keywords: ['argus', 'threatnexus', 'dashboard', 'pivot', 'actor', 'malware', 'cve', 'globe'],
  },
  {
    path: '/threatintel/about',
    label: 'About the Platform',
    description: "What's covered, data principles, and the analyst-first design intent.",
    sectionLabel: 'Threat Intel · Reference',
    group: 'threatintel',
  },
  {
    path: '/threatintel/copilot',
    label: 'Threat Intel Copilot',
    description: 'Conversational threat-intel assistant - ask, pivot, summarize.',
    sectionLabel: 'Threat Intel · Tools',
    group: 'threatintel',
    keywords: ['ai', 'assistant', 'chat'],
  },
  {
    path: '/threatintel/search',
    label: 'Unified Search (alias)',
    description: 'Alias for the unified-search omnibox inside the Tools hub.',
    sectionLabel: 'Threat Intel · Tools',
    group: 'threatintel',
    keywords: ['search', 'omni', 'find'],
  },
  {
    path: '/threatintel/settings',
    label: 'Settings',
    description: 'Platform settings - API keys, default view, and notification preferences.',
    sectionLabel: 'Threat Intel · Operations',
    group: 'threatintel',
  },
  {
    path: '/threatintel/ach',
    label: 'ACH (alias)',
    description: 'Alias for the Tools hub.',
    sectionLabel: 'Threat Intel · Tools',
    group: 'threatintel',
  },

  // Predictive / landscape
  {
    path: '/threatintel/predictive',
    label: 'Predictive Intel',
    description: 'Predictive threat intelligence - AI-driven forecasting from current trends.',
    sectionLabel: 'Threat Intel · Predictive',
    group: 'threatintel',
  },
  {
    path: '/threatintel/predictive/:tab',
    label: 'Predictive Intel (tab)',
    description: 'Predictive intelligence tab - landscape, assessments, metrics, or dashboard.',
    sectionLabel: 'Threat Intel · Predictive',
    group: 'threatintel',
  },
  {
    path: '/threatintel/predictions',
    label: 'Predictions',
    description: 'Forward-looking threat predictions with confidence scoring.',
    sectionLabel: 'Threat Intel · Predictive',
    group: 'threatintel',
  },
  {
    path: '/threatintel/threat-landscape',
    label: 'Threat Landscape (alias)',
    description: 'Alias for the predictive / dashboard view.',
    sectionLabel: 'Threat Intel · Predictive',
    group: 'threatintel',
  },
  {
    path: '/threatintel/metrics',
    label: 'Metrics (alias)',
    description: 'Alias for the predictive / metrics view.',
    sectionLabel: 'Threat Intel · Predictive',
    group: 'threatintel',
  },
  {
    path: '/threatintel/intel-dashboard',
    label: 'Intel Dashboard',
    description: 'Curated intel dashboard - top stories, top IOCs, and trending actors.',
    sectionLabel: 'Threat Intel · Predictive',
    group: 'threatintel',
  },
  {
    path: '/threatintel/pir-dashboard',
    label: 'PIR Dashboard',
    description: 'Priority Intelligence Requirements dashboard - coverage and gaps.',
    sectionLabel: 'Threat Intel · Predictive',
    group: 'threatintel',
  },
  {
    path: '/threatintel/assessments',
    label: 'Assessments',
    description: 'Threat-intel assessments - formal, scored, and time-bounded.',
    sectionLabel: 'Threat Intel · Predictive',
    group: 'threatintel',
  },
  {
    path: '/threatintel/assessments/:id',
    label: 'Assessment',
    description: 'A single threat-intel assessment.',
    sectionLabel: 'Threat Intel · Predictive',
    group: 'threatintel',
  },
  {
    path: '/threatintel/predictive/dashboard',
    label: 'Threat Landscape',
    description:
      'Combined intel dashboard - program health, feed reliability, snapshot metrics, source reliability, maturity, and quick actions.',
    sectionLabel: 'Threat Intel · Predictive',
    group: 'threatintel',
    keywords: ['dashboard', 'health', 'feed', 'reliability', 'snapshot', 'maturity', 'KPI'],
  },

  // Actors
  {
    path: '/threatintel/actors',
    label: 'Actor Directory',
    description: 'Unified actor browser - MITRE ATT&CK, MISP Galaxy, and platform database.',
    sectionLabel: 'Threat Intel · Actors',
    group: 'threatintel',
  },
  {
    path: '/threatintel/actors/:slug',
    label: 'Threat Actor Profile',
    description: 'Per-actor profile - aliases, TTPs, campaigns, infrastructure, and IOCs.',
    sectionLabel: 'Threat Intel · Actors',
    group: 'threatintel',
  },
  {
    path: '/threatintel/actor-dna',
    label: 'Actor DNA (alias)',
    description: 'Alias for the Actor Directory.',
    sectionLabel: 'Threat Intel · Actors',
    group: 'threatintel',
  },
  {
    path: '/threatintel/actor-kb',
    label: 'Actor KB (alias)',
    description: 'Alias for the Actor Directory.',
    sectionLabel: 'Threat Intel · Actors',
    group: 'threatintel',
  },
  {
    path: '/threatintel/actor-timeline',
    label: 'Actor Timeline',
    description: 'Actor activity timeline - operations, leaks, and infrastructure churn over time.',
    sectionLabel: 'Threat Intel · Actors',
    group: 'threatintel',
  },
  {
    path: '/threatintel/actor-usernames',
    label: 'Actor Usernames',
    description: 'Usernames attributed to threat actors - pivots from handles to personas.',
    sectionLabel: 'Threat Intel · Actors',
    group: 'threatintel',
  },
  {
    path: '/threatintel/threat-actor-catalog',
    label: 'Threat Actor Catalog (alias)',
    description: 'Alias for the Actor Directory.',
    sectionLabel: 'Threat Intel · Actors',
    group: 'threatintel',
  },
  {
    path: '/threatintel/threat-actor-db',
    label: 'Threat Actor DB (alias)',
    description: 'Alias for the Actor Directory.',
    sectionLabel: 'Threat Intel · Actors',
    group: 'threatintel',
  },
  {
    path: '/threatintel/intelligence-gaps',
    label: 'Intelligence Gaps',
    description: 'Coverage gaps in the threat-intel corpus.',
    sectionLabel: 'Threat Intel · Actors',
    group: 'threatintel',
  },

  // Campaigns
  {
    path: '/threatintel/campaigns',
    label: 'Campaigns',
    description: 'Campaign lifecycle tracking, cross-campaign correlation, and attribution framework.',
    sectionLabel: 'Threat Intel · Campaigns',
    group: 'threatintel',
  },
  {
    path: '/threatintel/campaigns/:id',
    label: 'Campaign Detail',
    description: 'Per-campaign detail - timeline, IOCs, victims, and TTPs.',
    sectionLabel: 'Threat Intel · Campaigns',
    group: 'threatintel',
  },
  {
    path: '/threatintel/campaign-lifecycle',
    label: 'Campaign Lifecycle',
    description: 'Lifecycle view of campaigns - discovery, exploitation, monetization, and decay.',
    sectionLabel: 'Threat Intel · Campaigns',
    group: 'threatintel',
  },
  {
    path: '/threatintel/campaign-generator',
    label: 'Campaign Generator',
    description: 'Generate a campaign draft from a set of IOCs and TTPs.',
    sectionLabel: 'Threat Intel · Campaigns',
    group: 'threatintel',
  },
  {
    path: '/threatintel/attribution',
    label: 'Attribution Framework',
    description: 'Multi-signal attribution framework - confidence scoring and evidence ledger.',
    sectionLabel: 'Threat Intel · Campaigns',
    group: 'threatintel',
  },
  {
    path: '/threatintel/cross-campaign',
    label: 'Cross-Campaign Correlation',
    description: 'Find overlapping infrastructure, malware, and TTPs across campaigns.',
    sectionLabel: 'Threat Intel · Campaigns',
    group: 'threatintel',
  },
  {
    path: '/threatintel/correlation',
    label: 'Correlation',
    description: 'Cross-source correlation view - pivot by indicator, actor, or campaign.',
    sectionLabel: 'Threat Intel · Campaigns',
    group: 'threatintel',
  },
  {
    path: '/threatintel/cross-correlate',
    label: 'Cross-Correlate',
    description: 'Ad-hoc cross-source correlation between two indicators or actors.',
    sectionLabel: 'Threat Intel · Campaigns',
    group: 'threatintel',
  },
  {
    path: '/threatintel/observe',
    label: 'Observe',
    description: 'Observation workspace - pin indicators and watch the correlated signal stream.',
    sectionLabel: 'Threat Intel · Campaigns',
    group: 'threatintel',
  },

  // Live intel
  {
    path: '/threatintel/live-feed',
    label: 'Live Threat Feed',
    description:
      'Unified real-time feed — 30+ sources, CVE, IOC, ransomware, actor activity, MITRE mapping, STIX export. Inspired by threatintelligence.dk.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
    keywords: ['live feed', 'threatintel.dk', 'consolidated', 'real-time', 'unified', 'kpi', 'cve', 'ioc', 'stix'],
  },
  {
    path: '/threatintel/live-center',
    label: 'Live Center',
    description: 'Real-time intel center - live IOCs, breaking campaigns, and trending stories.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/cve/:id',
    label: 'CVE Detail',
    description:
      'CVE deep-dive — severity, risk assessment, exploitability, affected products, remediation, detection, attack timeline, IOCs, MITRE, STIX export.',
    sectionLabel: 'Threat Intel · CVEs',
    group: 'threatintel',
    keywords: ['cve', 'detail', 'risk', 'exploitability', 'remediation', 'detection', 'timeline', 'kev'],
  },
  {
    path: '/threatintel/cves/:cveId',
    label: 'CVE Detail (alias)',
    description: 'Alias for CVE detail — threatintel.dk style deep-dive.',
    sectionLabel: 'Threat Intel · CVEs',
    group: 'threatintel',
  },
  {
    path: '/threatintel/social',
    label: 'Social & Telegram Feeds',
    description: 'Cybersec Telegram firehose, Reddit, X/Bluesky, Mastodon, prediction markets.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/social/:tab',
    label: 'Social Hub',
    description: 'Social hub - Telegram, X, Reddit, Mastodon, prediction markets, scam watch.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/darkweb',
    label: 'Dark Web Watch',
    description: 'Aggregated leak-site, ransomware, breach activity, and per-source separation.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/darkweb/:tab',
    label: 'Darkweb Hub',
    description: 'Dark-web hub - leaks, ransomware, forums, onion-watch, deepdarkCTI.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/iocs/hub',
    label: 'IOC Radar',
    description:
      'One surface for indicators - live multi-provider stream, enrichment, ingest-ready feeds, entity resolution, C2 tracking and playbooks, threat map and correlation.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
    keywords: ['ioc', 'indicator', 'radar', 'live iocs', 'enrichment', 'c2', 'playbooks', 'threat map', 'correlation'],
  },
  {
    path: '/threatintel/c2-tracker',
    label: 'C2 Tracker',
    description: 'Command-and-control tracker - known C2 infrastructure, IPs, and SSL fingerprints.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
    keywords: ['c2', 'command and control'],
  },
  {
    path: '/threatintel/ioc-enrichment',
    label: 'IOC Enrichment',
    description: 'IOC enrichment - pivot an indicator through vendor feeds and reputation sources.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/entity-resolution',
    label: 'Entity Resolution',
    description: 'Entity resolution - deduplicate and cluster indicators across sources.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/threat-map',
    label: 'Threat Map',
    description: 'Geolocated threat map - origin, target, and attack type per indicator.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/soc-iocs',
    label: 'SOC IOCs (alias)',
    description: 'Alias for the IOC hub live view.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/soc-ransomware',
    label: 'SOC Ransomware (alias)',
    description: 'Alias for the SOC ransomware dashboard.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/soc-vulns',
    label: 'SOC Vulnerabilities (alias)',
    description: 'Alias for the SOC vulnerability dashboard.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/soc-dashboard',
    label: 'SOC Dashboards',
    description: 'Red/cyan/purple panels - ransomware, vulnerabilities, and IOC stream with consensus scoring.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
    keywords: ['soc', 'security operations', 'ransomware', 'vulnerability', 'ioc', 'stream', 'dashboard'],
  },
  {
    path: '/threatintel/live-iocs',
    label: 'Live IOCs (alias)',
    description: 'Alias for the live IOC stream.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/threat-feeds',
    label: 'Threat Feeds (alias)',
    description: 'Alias for the feed hub.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/mythreatintel',
    label: 'My Threat Intel (alias)',
    description: 'Alias for the Social hub.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/status',
    label: 'Status (alias)',
    description: 'Alias for the Social hub status view.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/feeds',
    label: 'Feed Hub',
    description: 'Feed management - sources, scheduler, alert engine, file catalog, aggregated feeds.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/feeds/:tab',
    label: 'Feed Hub (tab)',
    description: 'Feed hub tab - sources, scheduler, status, quality, or catalog.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/feed-sources',
    label: 'Feed Sources',
    description: 'Feed source list - add, remove, and edit upstream feeds.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/feed-scheduler',
    label: 'Feed Scheduler',
    description: 'Feed scheduler - when each source polls and how failures are retried.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/feed-quality',
    label: 'Feed Quality',
    description: 'Feed quality scorecard - precision, recall, freshness, and signal-to-noise.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/feed-catalog',
    label: 'Feed Catalog',
    description: 'Catalog of all known feeds - taxonomy, examples, and provenance.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/aggregated-feeds',
    label: 'Aggregated Feeds',
    description: 'Aggregated feed views - merged signal from multiple upstream feeds.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/source-health',
    label: 'Source Health',
    description: 'Source health monitor - uptime, latency, error rate per upstream.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/detection-coverage',
    label: 'Detection Coverage',
    description:
      'Joins CISA KEV and EPSS against published detection rules to show which known-exploited vulnerabilities your SIEM has no rule for.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
    keywords: ['kev', 'detection', 'sigma', 'sentinel', 'splunk', 'elastic', 'siem', 'coverage', 'gap', 'epss'],
  },
  {
    path: '/threatintel/source-reliability',
    label: 'Source Reliability',
    description: 'Source reliability scoring - historical accuracy, citation count, and decay.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/collection-slo',
    label: 'Collection SLO',
    description: 'Collection SLO - coverage, freshness, and availability targets.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/facilities',
    label: 'Facilities',
    description: 'Collection facilities - cloud accounts, API keys, and quota usage.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/watches',
    label: 'Watches',
    description: 'Watch lists - keyword, indicator, and entity watches with notification routing.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/investigations',
    label: 'Investigations (alias)',
    description: 'Alias for the Investigations workspace inside the Tools hub.',
    sectionLabel: 'Threat Intel · Tools',
    group: 'threatintel',
  },
  {
    path: '/threatintel/observable-db',
    label: 'Observable DB',
    description: 'Observable database - catalog of every observed indicator across feeds.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },

  // Detection
  {
    path: '/threatintel/detections',
    label: 'Detection Hub',
    description: 'Detection rules (Sigma/YARA/Suricata), GoXDR KQL, CVE feeds, KEV, malware IOCs.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
  },
  {
    path: '/threatintel/detections/:tab',
    label: 'Detection Hub (tab)',
    description: 'Detection hub tab - detections, signal, yara, disarm.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
  },
  {
    path: '/threatintel/signal',
    label: 'Signal (alias)',
    description: 'Alias for the Detection Hub signal view.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
  },
  {
    path: '/threatintel/threatsignal',
    label: 'Threat Signal (alias)',
    description: 'Alias for the Detection Hub signal view.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
  },
  {
    path: '/threatintel/yara',
    label: 'YARA (alias)',
    description: 'Alias for the Detection Hub yara view.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
  },
  {
    path: '/threatintel/rules',
    label: 'Detection Rules (alias)',
    description: 'Alias for the Detection Hub detections view.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
  },
  {
    path: '/threatintel/disarm',
    label: 'DISARM Framework',
    description: 'DISARM disinformation framework - detection engineering for influence ops.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
  },
  {
    path: '/threatintel/cves',
    label: 'CVE Hub',
    description: 'Live CVE updates, exploitable CVEs, CISA KEV, GitHub advisories, K8s CVE feed.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
  },
  {
    path: '/threatintel/cves/:tab',
    label: 'CVE Hub (tab)',
    description: 'CVE hub tab - list, KEV, exploitable, PoC scanner, cyber news, K8s, CERT-In, health.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
    keywords: ['poc', 'scanner', 'github', 'news', 'feed', 'health', 'nvd', 'epss', 'kev'],
  },
  {
    path: '/threatintel/cve-list',
    label: 'CVE List (alias)',
    description: 'Alias for the CVE Hub list view.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
  },
  {
    path: '/threatintel/cve-resources',
    label: 'CVE Resources (alias)',
    description: 'Alias for the CVE Hub.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
  },
  {
    path: '/threatintel/malware',
    label: 'Malware Hub',
    description: 'Malware IOC browser (50+ families), Malpedia, and Maltrail APT trails.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
  },
  {
    path: '/threatintel/malware/:tab',
    label: 'Malware Hub (tab)',
    description: 'Malware hub tab - IOCs, vault, packages, malpedia, maltrail, sandbox.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
  },
  {
    path: '/threatintel/malware-sandbox',
    label: 'Malware Sandbox',
    description: 'Hash lookup across 10+ public sandbox platforms - consensus verdict, family attribution.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
  },
  {
    path: '/threatintel/malware-iocs',
    label: 'Malware IOCs (alias)',
    description: 'Alias for the Malware Hub IOCs view.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
  },
  {
    path: '/threatintel/malware-vault',
    label: 'Malware Vault (alias)',
    description: 'Alias for the Malware Hub vault view.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
  },
  {
    path: '/threatintel/malicious-packages',
    label: 'Malicious Packages',
    description: 'Malicious-package feed - typosquats, backdoored deps, and supply-chain attacks.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
  },
  {
    path: '/threatintel/entity-graph',
    label: 'Entity Graph',
    description: 'Interactive topology of CVEs, actors, IOCs, sectors, and techniques - relationship visualization.',
    sectionLabel: 'Threat Intel · Tools',
    group: 'threatintel',
    keywords: ['entity', 'graph', 'topology', 'relationship', 'visualization', 'network'],
  },
  {
    path: '/threatintel/malpedia',
    label: 'Malpedia (alias)',
    description: 'Alias for the Malware Hub malpedia view.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
  },
  {
    path: '/threatintel/maltrail',
    label: 'Maltrail (alias)',
    description: 'Alias for the Malware Hub maltrail view.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
  },
  {
    path: '/threatintel/infostealer',
    label: 'Infostealer (alias)',
    description: 'Alias for the Malware Hub.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
  },
  {
    path: '/threatintel/infostealer/:slug',
    label: 'Infostealer Family',
    description: 'Per-family infostealer detail - indicators, capabilities, and post-infection TTPs.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
  },
  {
    path: '/threatintel/phishing',
    label: 'Phishing Defense',
    description: 'Phishing hunting wordlists, phish feed, email defense, and domain impersonation.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
  },
  {
    path: '/threatintel/phishing/:tab',
    label: 'Phishing Hub',
    description: 'Phishing hub tab - feed, defense, impersonation, wordlists.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
  },
  {
    path: '/threatintel/phishing-wordlists',
    label: 'Phishing Wordlists (alias)',
    description: 'Alias for the phishing defense wordlists view.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
  },

  // OSINT
  {
    path: '/threatintel/osint',
    label: 'OSINT Hub',
    description: 'Username search (291k handles), OSINT framework (70+ tools), OSINT country map.',
    sectionLabel: 'Threat Intel · OSINT',
    group: 'threatintel',
  },
  {
    path: '/threatintel/osint/:tab',
    label: 'OSINT Hub (tab)',
    description: 'OSINT hub tab - username, framework, map, toolbox, secops, cli.',
    sectionLabel: 'Threat Intel · OSINT',
    group: 'threatintel',
  },
  {
    path: '/threatintel/osint-framework',
    label: 'OSINT Framework (alias)',
    description: 'Alias for the OSINT hub framework view.',
    sectionLabel: 'Threat Intel · OSINT',
    group: 'threatintel',
  },
  {
    path: '/threatintel/osint-map',
    label: 'OSINT Map (alias)',
    description: 'Alias for the OSINT hub map view.',
    sectionLabel: 'Threat Intel · OSINT',
    group: 'threatintel',
  },
  {
    path: '/threatintel/curated-toolbox',
    label: 'Curated Toolbox',
    description: 'Curated OSINT toolbox - analyst-grade tooling, grouped by tradecraft niche.',
    sectionLabel: 'Threat Intel · OSINT',
    group: 'threatintel',
  },
  {
    path: '/threatintel/secops-tools',
    label: 'SecOps Tools',
    description: 'SecOps catalog - vendor and open-source security operations tools.',
    sectionLabel: 'Threat Intel · OSINT',
    group: 'threatintel',
  },
  {
    path: '/threatintel/osint-cli-tools',
    label: 'OSINT CLI Tools (alias)',
    description: 'Alias for the OSINT hub CLI view.',
    sectionLabel: 'Threat Intel · OSINT',
    group: 'threatintel',
  },

  // Infra
  {
    path: '/threatintel/infra',
    label: 'Infra Hub',
    description: 'Infrastructure hub - ASN, IP space, hosting, and cert graphs.',
    sectionLabel: 'Threat Intel · Infra',
    group: 'threatintel',
  },
  {
    path: '/threatintel/infra/:tab',
    label: 'Infra Hub (tab)',
    description: 'Infra hub tab - search, ASN, IP neighbors, hosting pivots.',
    sectionLabel: 'Threat Intel · Infra',
    group: 'threatintel',
  },
  {
    path: '/threatintel/infra-search',
    label: 'Infra Search',
    description: 'Infrastructure search - find related infrastructure across ASN, IP, and cert graphs.',
    sectionLabel: 'Threat Intel · Infra',
    group: 'threatintel',
  },
  {
    path: '/threatintel/domain-monitor',
    label: 'Domain Monitor',
    description: 'Domain monitor - watch a list of domains for cert, whois, and DNS changes.',
    sectionLabel: 'Threat Intel · Infra',
    group: 'threatintel',
  },
  {
    path: '/threatintel/certstream',
    label: 'CertStream Live',
    description: 'Live certificate-transparency stream - watch new certs in real time.',
    sectionLabel: 'Threat Intel · Infra',
    group: 'threatintel',
    keywords: ['ct', 'certificate'],
  },
  {
    path: '/threatintel/bitwire-blocklist',
    label: 'Bitwire Blocklist',
    description: 'Bitwire curated IP blocklist - phishing and C2 infrastructure.',
    sectionLabel: 'Threat Intel · Infra',
    group: 'threatintel',
  },

  // Briefings + research hub
  {
    path: '/threatintel/briefings',
    label: 'Briefings & Reports',
    description: 'Daily/weekly tactical digests, threat-landscape reports, and assessments.',
    sectionLabel: 'Threat Intel · Briefings',
    group: 'threatintel',
  },
  {
    path: '/threatintel/briefings/:slug',
    label: 'Briefing',
    description: 'A single briefing - narrative, IOCs, and detection logic.',
    sectionLabel: 'Threat Intel · Briefings',
    group: 'threatintel',
  },
  {
    path: '/threatintel/research-hub',
    label: 'Research Hub',
    description: 'Research hub - original reports, writeups, and external research.',
    sectionLabel: 'Threat Intel · Research',
    group: 'threatintel',
  },
  {
    path: '/threatintel/research-hub/:tab',
    label: 'Research Hub (tab)',
    description: 'Research hub tab - research, writeups, redhunt, AI reports, reports.',
    sectionLabel: 'Threat Intel · Research',
    group: 'threatintel',
  },
  {
    path: '/threatintel/research',
    label: 'Research (alias)',
    description: 'Alias for the Research Hub research view.',
    sectionLabel: 'Threat Intel · Research',
    group: 'threatintel',
  },
  {
    path: '/threatintel/research/:slug',
    label: 'Research Post',
    description: 'A single research post - narrative, IOCs, and detection logic.',
    sectionLabel: 'Threat Intel · Research',
    group: 'threatintel',
  },
  {
    path: '/threatintel/reports',
    label: 'Threat Intel Reports',
    description: 'Original research reports with IOCs, detection rules, and severity scoring.',
    sectionLabel: 'Threat Intel · Research',
    group: 'threatintel',
  },
  {
    path: '/threatintel/writeups',
    label: 'Writeups',
    description: 'Long-form writeups - deep dives on incidents, malware, and tradecraft.',
    sectionLabel: 'Threat Intel · Research',
    group: 'threatintel',
  },
  {
    path: '/threatintel/redhunt-labs',
    label: 'RedHunt Labs Research',
    description: 'RedHunt Labs research - curated reports on adversary TTPs.',
    sectionLabel: 'Threat Intel · Research',
    group: 'threatintel',
  },
  {
    path: '/threatintel/redhunt-insights',
    label: 'RedHunt Insights',
    description: 'RedHunt Insights - long-form analysis and tradecraft posts.',
    sectionLabel: 'Threat Intel · Research',
    group: 'threatintel',
  },
  {
    path: '/threatintel/ai-report',
    label: 'AI Report',
    description: 'AI-assisted report - auto-drafted from a set of IOCs and TTPs.',
    sectionLabel: 'Threat Intel · Research',
    group: 'threatintel',
  },

  // Wiki + knowledge + external
  {
    path: '/threatintel/wiki',
    label: 'Knowledge Base',
    description: 'Long-form articles on Telegram OSINT, dark-web monitoring, MITRE workflows.',
    sectionLabel: 'Threat Intel · Reference',
    group: 'threatintel',
  },
  {
    path: '/threatintel/wiki/:slug',
    label: 'Wiki Article',
    description: 'A single wiki article - concept, references, and analyst notes.',
    sectionLabel: 'Threat Intel · Reference',
    group: 'threatintel',
  },
  {
    path: '/threatintel/:hubId',
    label: 'Threat Intel Category',
    description:
      'SaaS-style category landing for any threat-intel hub (actors, iocs, cves, malware, feeds, social, darkweb, phishing, infra, detections, research-hub, wiki, osint, tools, external, predictive, campaigns).',
    sectionLabel: 'Threat Intel · Categories',
    group: 'threatintel',
  },

  {
    path: '/threatintel/external',
    label: 'External Resources',
    description: 'Off-site cross-references - dashboards, OSINT directories, training labs, sample sources.',
    sectionLabel: 'Threat Intel · Reference',
    group: 'threatintel',
  },
  {
    path: '/threatintel/external/:tab',
    label: 'External Hub',
    description: 'External hub tab - external, awesome-lists, projectdiscovery.',
    sectionLabel: 'Threat Intel · Reference',
    group: 'threatintel',
  },
  {
    path: '/threatintel/external-resources',
    label: 'External Resources (alias)',
    description: 'Alias for the external hub.',
    sectionLabel: 'Threat Intel · Reference',
    group: 'threatintel',
  },
  {
    path: '/threatintel/awesome-lists',
    label: 'Awesome Lists (alias)',
    description: 'Alias for the external hub awesome-lists view.',
    sectionLabel: 'Threat Intel · Reference',
    group: 'threatintel',
  },
  {
    path: '/threatintel/projectdiscovery',
    label: 'ProjectDiscovery (alias)',
    description: 'Alias for the external hub projectdiscovery view.',
    sectionLabel: 'Threat Intel · Reference',
    group: 'threatintel',
  },

  // Tools hub
  {
    path: '/threatintel/tools',
    label: 'Frameworks & Tools',
    description: 'MITRE ATT&CK, ATLAS, insider threat matrix, ACH, F3EAD, AI copilot, analysis orchestration.',
    sectionLabel: 'Threat Intel · Tools',
    group: 'threatintel',
  },
  {
    path: '/threatintel/tools/:tab',
    label: 'Tools Hub',
    description: 'Tools hub tab - copilot, mcp, misp, stix, graph, investigations, watches, settings, unified-search.',
    sectionLabel: 'Threat Intel · Tools',
    group: 'threatintel',
  },
  {
    path: '/threatintel/tools/unified-search',
    label: 'Unified Search',
    description: 'Cross-source omnibox - search the platform, query IOC pivots, and trigger an AI summary.',
    sectionLabel: 'Threat Intel · Tools',
    group: 'threatintel',
    keywords: ['search', 'omni', 'find', 'q='],
  },
  {
    path: '/threatintel/stix-bundles',
    label: 'STIX Bundles (alias)',
    description: 'Alias for the Tools hub STIX browser.',
    sectionLabel: 'Threat Intel · Tools',
    group: 'threatintel',
  },
  {
    path: '/threatintel/ti-mindmap',
    label: 'TI Mindmap Studio',
    description:
      'Paste a threat-report URL or text; the edge LLM writes a tweet-length dossier, a Mermaid mindmap, an execution-ordered TTP timeline, and an ATT&CK Navigator layer. Independently ported from format81/TI-Mindmap-GPT (GPLv3) + TI Mindmap HUB research (CC BY-NC) onto the platform LLM chain.',
    sectionLabel: 'Threat Intel · Tools',
    group: 'threatintel',
    keywords: ['ti mindmap', 'mindmap studio', 'mermaid', 'navigator layer', 'ttp', 'dossier', 'threat report', 'llm'],
  },
  {
    path: '/threatintel/mcp-search',
    label: 'MCP Search · TI Mindmap Hub',
    description:
      'Search 1,628+ threat intelligence reports, CVEs, IOCs, briefings, STIX bundles, and knowledge graph via 25 MCP tools on ti-mindmap-hub.com. Includes the full MCP Tools Reference — every tool name, description, and parameters — plus report details, AI summaries, mindmaps, TTPs, IOCs, and STIX slices. Filter by severity and date range.',
    sectionLabel: 'Threat Intel · Tools',
    group: 'threatintel',
    keywords: [
      'mindmap',
      'ti-mindmap',
      'ti mindmap hub',
      'mcp',
      'model context protocol',
      'reports',
      'cve',
      'ioc',
      'briefing',
      'stix',
      'knowledge graph',
      'threat intelligence',
      'search',
      'tool',
      'mcp search',
      'ti-mindmap-hub',
      'list_reports',
      'get_report_details',
      'get_report_content',
      'get_available_sources',
      'get_available_tags',
      'search_ioc',
      'search_cve',
      'kg_search',
      'kg_cluster',
      'stix bundle',
      'submit_article',
      'get_statistics',
    ],
  },
  {
    path: '/threatintel/misp-browser',
    label: 'MISP Browser (alias)',
    description: 'Alias for the Tools hub MISP browser.',
    sectionLabel: 'Threat Intel · Tools',
    group: 'threatintel',
  },
  {
    path: '/threatintel/relationship-graph',
    label: 'Relationship Graph (alias)',
    description: 'Alias for the Tools hub relationship graph.',
    sectionLabel: 'Threat Intel · Tools',
    group: 'threatintel',
  },
  {
    path: '/threatintel/ioc-feeds',
    label: 'IOC Feeds',
    description: 'Structured indicator feeds ready for SIEM, EDR, or CTI platform ingestion.',
    sectionLabel: 'Threat Intel · Tools',
    group: 'threatintel',
  },
  {
    path: '/threatintel/analyze',
    label: 'Analyze',
    description: 'Ad-hoc analysis workspace - paste data, run enrichment, and pivot.',
    sectionLabel: 'Threat Intel · Tools',
    group: 'threatintel',
  },
  {
    path: '/threatintel/knowledge-graph',
    label: 'Knowledge Graph',
    description: 'Knowledge graph - entities, relationships, and cross-source pivots.',
    sectionLabel: 'Threat Intel · Tools',
    group: 'threatintel',
  },
  {
    path: '/threatintel/knowledge-hub',
    label: 'Knowledge Hub',
    description: 'Knowledge hub - wiki, learning, and external research entry points.',
    sectionLabel: 'Threat Intel · Tools',
    group: 'threatintel',
  },
  {
    path: '/threatintel/redhunt-labs-research',
    label: 'RedHunt Labs Research (page)',
    description: 'RedHunt Labs research - curated reports and tradecraft posts.',
    sectionLabel: 'Threat Intel · Research',
    group: 'threatintel',
  },

  // Frameworks + reference (alias-only or in the tools hub)
  {
    path: '/threatintel/atlas',
    label: 'MITRE ATLAS (alias)',
    description: 'Alias for the Knowledge Base ATLAS tab.',
    sectionLabel: 'Threat Intel · Reference',
    group: 'threatintel',
  },
  {
    path: '/threatintel/mitre',
    label: 'MITRE ATT&CK (alias)',
    description: 'Alias for the Knowledge Base MITRE ATT&CK tab.',
    sectionLabel: 'Threat Intel · Reference',
    group: 'threatintel',
  },
  {
    path: '/threatintel/owasp-ai-landscape',
    label: 'OWASP AI Landscape (alias)',
    description: 'Alias for the Knowledge Base OWASP AI tab.',
    sectionLabel: 'Threat Intel · Reference',
    group: 'threatintel',
  },
  {
    path: '/threatintel/insider-threat-matrix',
    label: 'Insider Threat Matrix (alias)',
    description: 'Alias for the Knowledge Base Insider tab.',
    sectionLabel: 'Threat Intel · Reference',
    group: 'threatintel',
  },
  {
    path: '/threatintel/f3ead',
    label: 'F3EAD (alias)',
    description: 'Alias for the Knowledge Base F3EAD tab.',
    sectionLabel: 'Threat Intel · Reference',
    group: 'threatintel',
  },
  {
    path: '/threatintel/f2t2ea',
    label: 'F2T2EA (alias)',
    description: 'Alias for the Knowledge Base F2T2EA tab.',
    sectionLabel: 'Threat Intel · Reference',
    group: 'threatintel',
  },
  {
    path: '/threatintel/ooda',
    label: 'OODA Loop (alias)',
    description: 'Alias for the Knowledge Base OODA tab.',
    sectionLabel: 'Threat Intel · Reference',
    group: 'threatintel',
  },
  {
    path: '/threatintel/kill-chain-v2',
    label: 'Cyber Kill Chain v2 (alias)',
    description: 'Alias for the Knowledge Base Kill Chain v2 tab.',
    sectionLabel: 'Threat Intel · Reference',
    group: 'threatintel',
  },
  {
    path: '/threatintel/unified-kill-chain',
    label: 'Unified Kill Chain (alias)',
    description: 'Alias for the Knowledge Base Unified Kill Chain tab.',
    sectionLabel: 'Threat Intel · Reference',
    group: 'threatintel',
  },
  {
    path: '/threatintel/llm-threat-atlas',
    label: 'LLM Threat Atlas (alias)',
    description: 'Alias for the Knowledge Base LLM tab.',
    sectionLabel: 'Threat Intel · Reference',
    group: 'threatintel',
  },
  {
    path: '/threatintel/disarm-framework',
    label: 'DISARM Framework (alias)',
    description: 'Alias for the Detection Hub DISARM view.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
  },

  // Dark-web sub-tabs
  {
    path: '/threatintel/breach',
    label: 'Breach (alias)',
    description: 'Alias for the Darkweb Hub social/telegram view.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/breach-forums',
    label: 'Breach Forums (alias)',
    description: 'Alias for the Darkweb Hub forums view.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/cyber-crime',
    label: 'Cyber Crime (alias)',
    description: 'Alias for the Darkweb Hub social/telegram view.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/cybersec',
    label: 'Cybersec (alias)',
    description: 'Alias for the Social Hub telegram view.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/telegram',
    label: 'Telegram Intelligence Hub',
    description:
      'Unified Telegram CTI workspace - free cross-source search across channels and leak text, KPIs, and a card grid of all Telegram surfaces.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
    keywords: ['telegram', 'hub', 'firehose', 'collection', 'search', 'cti'],
  },
  {
    path: '/threatintel/telegram-watch',
    label: 'Telegram Watch (alias)',
    description: 'Alias for the Telegram Intelligence Hub.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/tech-ai-news',
    label: 'Tech & AI News (alias)',
    description: 'Alias for the Social Hub.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/onion-watch',
    label: 'Onion Watch (alias)',
    description: 'Alias for the Darkweb Hub onion-watch view.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/darkweb-tools',
    label: 'Dark Web Tools (alias)',
    description: 'Alias for the Darkweb Hub tools view.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/deepdarkcti',
    label: 'DeepDarkCTI (alias)',
    description: 'Alias for the Darkweb Hub deepdarkCTI view.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/re-leaks',
    label: 'Victim Releaks (alias)',
    description: 'Alias for the Darkweb Hub leaks view.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/ransomware-map',
    label: 'Ransomware Map (alias)',
    description: 'Alias for the Darkweb Hub ransomware view.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/ransomware-activity',
    label: 'Ransomware Activity (alias)',
    description: 'Alias for the Darkweb Hub ransomware view.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/ransom-report',
    label: 'Ransom Report (alias)',
    description: 'Alias for the Darkweb Hub ransomware view.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/negotiations',
    label: 'Negotiations (alias)',
    description: 'Alias for the Darkweb Hub ransomware view.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/ransomware-live',
    label: 'Ransomware Live',
    description: 'Live ransomware-victim feed with sector, country, and group attribution.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/cyberpulse',
    label: 'CyberPulse',
    description:
      'Breach, leak & cybercrime incident tracker - sourced from X/Twitter, Telegram, Reddit, Bluesky & Mastodon firehose. Broader than ransom.live.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
    keywords: [
      'breach',
      'leak',
      'cybercrime',
      'ransomware',
      'extortion',
      'data leak',
      'credential leak',
      'incident tracker',
    ],
  },
  {
    path: '/threatintel/infra/ai-honeypot',
    label: 'AI Honeypot Observatory',
    description:
      'LLM/AI endpoint honeypot intelligence - attacker categories, top IPs, and attack volume from ai-honeypots.com.',
    sectionLabel: 'Threat Intel · Infrastructure',
    group: 'threatintel',
    keywords: ['ai', 'llm', 'honeypot', 'mcp', 'credential harvester', 'scanner', 'ioc', 'blocklist'],
  },
  {
    path: '/threatintel/infra/ai-llm-intel',
    label: 'AI/LLM Threat Intel',
    description:
      'Campaigns, ATT&CK techniques, trends, and analyst write-ups on LLM-specific abuse - ClickFix lures, malicious MCP servers, prompt injection, relay-pool abuse.',
    sectionLabel: 'Threat Intel · Infrastructure',
    group: 'threatintel',
    keywords: [
      'ai',
      'llm',
      'threat intel',
      'campaign',
      'clickfix',
      'mcp',
      'prompt injection',
      'supply chain',
      'attack technique',
      'trend',
    ],
  },
  {
    path: '/threatintel/ai-honeypot-observatory',
    label: 'AI Honeypot Observatory (alias)',
    description: 'Alias for the AI Honeypot Observatory page.',
    sectionLabel: 'Threat Intel · Infrastructure',
    group: 'threatintel',
  },
  {
    path: '/threatintel/alerts',
    label: 'Alert Feed',
    description:
      'Prioritised threat intelligence alerts - noise-filtered, confidence-scored, and matched to your estate.',
    sectionLabel: 'Threat Intel · Monitoring',
    group: 'threatintel',
  },
  {
    path: '/threatintel/threat-actor-monitor',
    label: 'Threat Actor Monitor',
    description:
      'Real-time APT monitoring across 81 groups, 108 techniques, 39 OSINT feeds with MITRE ATT&CK + Kill Chain mapping — replication of hero-itsme/Global-Threat-Actor-Monitor expanded (40→81 groups, 29→108 techniques, 30→39 feeds).',
    sectionLabel: 'Threat Intel · Monitoring',
    group: 'threatintel',
    keywords: ['apt', 'threat actor', 'monitor', 'kill chain', 'mitre', 'osint', 'hero-itsme', 'groups', 'techniques'],
  },
  {
    path: '/threatintel/scam-watch',
    label: 'Scam Watch (alias)',
    description: 'Alias for the Social Hub scam view.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/crypto-scams',
    label: 'Crypto Scams (alias)',
    description: 'Alias for the Social Hub scam view.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/reddit',
    label: 'Reddit (alias)',
    description: 'Alias for the Social Hub reddit view.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/x',
    label: 'X (alias)',
    description: 'Alias for the Social Hub x view.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/x-live',
    label: 'X Live (alias)',
    description: 'Alias for the Social Hub x view.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/x-watch',
    label: 'X Watch (alias)',
    description: 'Alias for the Social Hub x view.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },

  // Detection / research aliases and one-offs
  {
    path: '/threatintel/pulse',
    label: 'Pulse Map (alias)',
    description: 'Alias for the global pulse map view.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/campaign-hub',
    label: 'Campaign Hub (alias)',
    description: 'Alias for the campaigns overview.',
    sectionLabel: 'Threat Intel · Campaigns',
    group: 'threatintel',
  },
  {
    path: '/threatintel/actor-hub',
    label: 'Actor Hub (alias)',
    description: 'Alias for the actor directory.',
    sectionLabel: 'Threat Intel · Actors',
    group: 'threatintel',
  },
  {
    path: '/threatintel/social-hub',
    label: 'Social Hub (alias)',
    description: 'Alias for the social hub.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/feed-hub',
    label: 'Feed Hub (alias)',
    description: 'Alias for the feed hub.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/ioc-hub',
    label: 'IOC Hub (alias)',
    description: 'Alias for the IOC hub.',
    sectionLabel: 'Threat Intel · Live',
    group: 'threatintel',
  },
  {
    path: '/threatintel/malware-hub',
    label: 'Malware Hub (alias)',
    description: 'Alias for the malware hub.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
  },
  {
    path: '/threatintel/external-hub',
    label: 'External Hub (alias)',
    description: 'Alias for the external hub.',
    sectionLabel: 'Threat Intel · Reference',
    group: 'threatintel',
  },
  {
    path: '/threatintel/research-hub-home',
    label: 'Research Hub Home (alias)',
    description: 'Alias for the research hub home.',
    sectionLabel: 'Threat Intel · Research',
    group: 'threatintel',
  },

  // Fill-in for the few DFIR redirect-targets that aren't a redirect.
  {
    path: '/dfir/dork-builder',
    label: 'Dork Builder',
    description: 'Compose Google / Bing / GitHub dorks from a template - filter by site, filetype, inurl.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
    keywords: ['dork', 'google', 'bing', 'osint'],
  },
  {
    path: '/dfir/google-dorks',
    label: 'Google Dorks',
    description: 'Google Dorks - ready-made search queries for exposed files, leaks, and misconfigs.',
    sectionLabel: 'DFIR · Investigate',
    group: 'dfir',
    keywords: ['dork', 'google', 'osint'],
  },
  {
    path: '/dfir/discord-watch',
    label: 'Discord Watch (alias)',
    description: 'Alias for the Social hub - Discord watchlists.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
  },
  {
    path: '/dfir/industry-news',
    label: 'Industry News (alias)',
    description: 'Alias for the Social hub - industry-news view.',
    sectionLabel: 'DFIR · Triage',
    group: 'dfir',
  },

  {
    path: '/share/report/:token',
    label: 'Shared Investigation Report',
    description:
      'Capability-token shared report — branded investigation findings with IOCs, MITRE mapping and share controls.',
    sectionLabel: 'Share',
    group: 'portfolio',
    keywords: ['share', 'report', 'capability', 'token', 'investigation'],
  },
  {
    path: '/threatintel/catalog',
    label: 'Page Catalog',
    description: 'Every routable page in the threat-intel area - searchable, filterable, grouped by category.',
    sectionLabel: 'Threat Intel · Home',
    group: 'threatintel',
    keywords: ['catalog', 'directory', 'browse', 'index', 'all pages'],
  },
  {
    path: '/threatintel/actors/hub',
    label: 'Actor Hub',
    description: 'RDIntel actor roster mirror + directory, timelines, DNA, usernames, profiles, and graphs.',
    sectionLabel: 'Threat Intel · Actors',
    group: 'threatintel',
    keywords: [
      'actor',
      'rdintel',
      'roster',
      'aliases',
      'directory',
      'timeline',
      'dna',
      'usernames',
      'profiles',
      'graph',
      'apt',
      'mitre',
    ],
  },
  {
    path: '/threatintel/actors/catalog',
    label: 'Catalog (alias)',
    description: 'Alias for the Actor Hub catalog tab - curated profiles of 15 major groups.',
    sectionLabel: 'Threat Intel · Actors',
    group: 'threatintel',
    keywords: ['catalog', 'actor', 'profiles'],
  },
  {
    path: '/threatintel/breach-hub',
    label: 'Breach Hub',
    description: 'Breach disclosures, forum tracking, and breach-watch monitoring.',
    sectionLabel: 'Threat Intel · Dark Web',
    group: 'threatintel',
    keywords: ['breach', 'disclosures', 'forums', 'watch', 'hibp'],
  },
  {
    path: '/threatintel/darkweb/watch',
    label: 'Watch',
    description: 'Dark web monitoring dashboard.',
    sectionLabel: 'Threat Intel · Dark Web',
    group: 'threatintel',
  },
  {
    path: '/threatintel/darkweb/markets',
    label: 'Markets',
    description: 'Darknet market timelines.',
    sectionLabel: 'Threat Intel · Dark Web',
    group: 'threatintel',
  },
  {
    path: '/threatintel/darkweb/darknetlist',
    label: 'Darknet Directory',
    description:
      'Live Tor site directory from darknetlist.is - 108 sites across 9 categories (markets, forums, news, security, comms, crypto, tools, AI) with up/down status, onion URLs, and fingerprints.',
    sectionLabel: 'Threat Intel · Dark Web',
    group: 'threatintel',
    keywords: ['darknetlist', 'tor', 'onion', 'directory', 'markets', 'forums', 'status'],
  },
  {
    path: '/threatintel/darkweb/recon',
    label: 'Dark Web Recon',
    description:
      'Search .onion sites, look up hidden service metadata, check BTC addresses for abuse, and scan Tor exit nodes.',
    sectionLabel: 'Threat Intel · Dark Web',
    group: 'threatintel',
  },
  {
    path: '/threatintel/darkweb/playbook',
    label: 'Research Playbook',
    description:
      'Dark-web research methodology - the AI pipeline, operational realities, OPSEC protocol, and investigator workflow.',
    sectionLabel: 'Threat Intel · Dark Web',
    group: 'threatintel',
    keywords: ['robin', 'networkchuck', 'methodology', 'opsec', 'safety', 'tor', 'onion', 'pipeline'],
  },
  {
    path: '/threatintel/darkweb/deepdark',
    label: 'DeepDark',
    description: 'DeepDark CTI sources.',
    sectionLabel: 'Threat Intel · Dark Web',
    group: 'threatintel',
  },
  {
    path: '/threatintel/darkweb/crime',
    label: 'Crime',
    description: 'Cybercrime ecosystem intelligence.',
    sectionLabel: 'Threat Intel · Dark Web',
    group: 'threatintel',
  },
  {
    path: '/threatintel/darkweb/infostealer',
    label: 'Infostealer',
    description: 'Infostealer log analysis.',
    sectionLabel: 'Threat Intel · Dark Web',
    group: 'threatintel',
  },
  {
    path: '/threatintel/darkweb/leaks',
    label: 'Secret Leaks',
    description: 'Secret and credential leak monitoring.',
    sectionLabel: 'Threat Intel · Dark Web',
    group: 'threatintel',
  },
  {
    path: '/threatintel/ransomware-hub',
    label: 'Ransomware Hub',
    description:
      'Unified ransomware and breach intelligence - victims, groups, countries, industries, TTPs, IOCs, sources and cross-source search, plus legacy activity/map/report tools.',
    sectionLabel: 'Threat Intel · Dark Web',
    group: 'threatintel',
    keywords: [
      'ransomware',
      'victims',
      'groups',
      'breach watch',
      'breachhouse',
      'ransomscope',
      'leakscope',
      'countries',
      'industries',
      'ttps',
      'iocs',
      'activity',
      'map',
      'ransomwhere',
      'report',
    ],
  },
  {
    path: '/threatintel/exposure',
    label: 'Exposure Check',
    description: 'One search across ransomware victims, sender blocklist, and phishing blacklists.',
    sectionLabel: 'Threat Intel · Dark Web',
    group: 'threatintel',
    keywords: ['exposure', 'domain', 'ransomware', 'blocklist'],
  },
  {
    path: '/threatintel/ai-escape',
    label: 'AI Escape Watch',
    description: 'Registry of AI agent containment failures - failed controls, containment chains, guardrail analysis.',
    sectionLabel: 'Threat Intel · Wiki',
    group: 'threatintel',
    keywords: ['ai', 'agent', 'containment', 'escape', 'guardrail', 'sandbox'],
  },
  {
    path: '/threatintel/ai-security',
    label: 'AI Security Hub',
    description:
      'Tabbed AI security surface - rogue agents, AI incidents, security-matrix tools, live vulns, advisories, prompt hunting, frameworks, and NHI scanner.',
    sectionLabel: 'Threat Intel · AI Security',
    group: 'threatintel',
    keywords: ['ai', 'security', 'hub', 'incidents', 'rogue', 'nhi', 'matrix', 'vuln'],
  },
  {
    path: '/threatintel/feeds/hub',
    label: 'Intel Feeds Hub',
    description:
      'Tabbed hub over the intel feeds - threat feeds, source reliability, ThreatCluster, Threaticon, OffSeq, CTIWatch, phishing blacklists, incident briefings and the feed reader.',
    sectionLabel: 'Threat Intel · Feeds',
    group: 'threatintel',
    keywords: ['feeds', 'hub', 'intel feeds', 'offseq', 'ctiwatch', 'threatcluster', 'threaticon'],
  },
  {
    path: '/threatintel/malware/hub',
    label: 'Malware Hub',
    description:
      'Tabbed hub over malware intelligence - IOC feeds, sandbox, supply chain, Malpedia, Maltrail, MMD toolkit and Kitploit.',
    sectionLabel: 'Threat Intel · Malware',
    group: 'threatintel',
    keywords: ['malware', 'hub', 'iocs', 'sandbox', 'malpedia', 'maltrail'],
  },
  {
    path: '/threatintel/detections/hub',
    label: 'Detection Hub',
    description:
      'Tabbed hub over detection engineering - rule catalogs, ATT&CK mappings, YARA, DISARM, coverage gaps and emulation tests.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
    keywords: ['detections', 'hub', 'sigma', 'yara', 'rulehound', 'atomic red team', 'coverage'],
  },
  {
    path: '/threatintel/research-hub/hub',
    label: 'Research Hub',
    description:
      'Tabbed hub over research - reports, write-ups, vendor research, attack-flow tooling, knowledge graph and ACH.',
    sectionLabel: 'Threat Intel · Research',
    group: 'threatintel',
    keywords: ['research', 'hub', 'reports', 'writeups', 'flowviz', 'mindmap'],
  },
  {
    path: '/threatintel/wiki/hub',
    label: 'Knowledge Hub',
    description:
      'Tabbed hub over knowledge and frameworks - intel wiki, MITRE ATT&CK, F3EAD, F2T2EA, OODA, kill chains and AI frameworks.',
    sectionLabel: 'Threat Intel · Wiki',
    group: 'threatintel',
    keywords: ['wiki', 'hub', 'frameworks', 'mitre', 'attack', 'kill chain'],
  },
  {
    path: '/threatintel/osint/hub',
    label: 'OSINT Hub',
    description:
      'Tabbed hub over OSINT - frameworks, CLI tools, country maps, curated toolboxes, directories, satellite tracking and CTI bookmarks.',
    sectionLabel: 'Threat Intel · OSINT',
    group: 'threatintel',
    keywords: ['osint', 'hub', 'framework', 'toolbox', 'directory', 'cheyenne'],
  },
  {
    path: '/threatintel/tools/hub',
    label: 'Tools Hub',
    description:
      'Tabbed hub over analyst tools - copilots, entity graph, MCP search, STIX hub, Telegram search and unified search.',
    sectionLabel: 'Threat Intel · Tools',
    group: 'threatintel',
    keywords: ['tools', 'hub', 'copilot', 'vera', 'entity graph', 'mcp', 'stix'],
  },
  {
    path: '/threatintel/social/hub',
    label: 'Social Hub',
    description:
      'Tabbed hub over live social feeds - firehose, tech and AI news, crypto-scam feed and Telegram intelligence.',
    sectionLabel: 'Threat Intel · Social',
    group: 'threatintel',
    keywords: ['social', 'hub', 'firehose', 'telegram', 'news', 'crypto scam'],
  },
  {
    path: '/threatintel/phishing/hub',
    label: 'Phishing Hub',
    description: 'Tabbed hub over phishing defense - phish feed, hunting wordlists and scam watch.',
    sectionLabel: 'Threat Intel · Phishing',
    group: 'threatintel',
    keywords: ['phishing', 'hub', 'phish', 'wordlists', 'scam'],
  },
  {
    path: '/threatintel/infra/hub',
    label: 'Infrastructure Hub',
    description:
      'Tabbed hub over infrastructure and cloud intelligence - cloud landscape, ASN/IP pivots, web asset monitoring and domain monitoring.',
    sectionLabel: 'Threat Intel · Infra',
    group: 'threatintel',
    keywords: ['infra', 'hub', 'cloud', 'webamon', 'domain', 'honeypot'],
  },
  {
    path: '/threatintel/predictive/hub',
    label: 'Dashboards & Predictive Hub',
    description:
      'Tabbed hub over dashboards and forecasting - program health, SOC panels, unified globe, CyberPulse, metrics and predictions.',
    sectionLabel: 'Threat Intel · Predictive',
    group: 'threatintel',
    keywords: ['predictive', 'dashboard', 'soc', 'globe', 'cyberpulse', 'predictions'],
  },
  {
    path: '/threatintel/external/hub',
    label: 'External Resources Hub',
    description:
      'Tabbed hub over external references - curated directories, awesome lists and third-party exposure lookups.',
    sectionLabel: 'Threat Intel · External',
    group: 'threatintel',
    keywords: ['external', 'hub', 'resources', 'awesome', 'cerast', 'threatmon'],
  },
  {
    path: '/threatintel/monitoring/hub',
    label: 'Monitoring Hub',
    description:
      'Tabbed hub over continuous monitoring - actor activity, prioritised alerts and live ransomware activity.',
    sectionLabel: 'Threat Intel · Monitoring',
    group: 'threatintel',
    keywords: ['monitoring', 'hub', 'alerts', 'actor monitor', 'ransomware live'],
  },
  {
    path: '/threatintel/darkweb/hub',
    label: 'Dark Web Hub',
    description:
      'Tabbed hub over dark-web and cybercrime intelligence - monitoring, markets, onion directories, infostealer logs, leaks and recon tools.',
    sectionLabel: 'Threat Intel · Dark Web',
    group: 'threatintel',
    keywords: ['dark web', 'hub', 'onion', 'markets', 'infostealer', 'leaks'],
  },
  {
    path: '/threatintel/ai-incidents',
    label: 'AI Incidents',
    description: 'Daily mirror of incidentdatabase.ai reports - AI harms in the wild, tracked per cite.',
    sectionLabel: 'Threat Intel · AI Security',
    group: 'threatintel',
    keywords: ['ai', 'incident', 'database', 'harm', 'cite', 'rss'],
  },
  {
    path: '/threatintel/ai-security-matrix',
    label: 'AI Security Matrix',
    description: 'Daily mirror of aisecuritymatrix.com - AI-enabled pentest, scanner, MCP, and skill tooling.',
    sectionLabel: 'Threat Intel · AI Security',
    group: 'threatintel',
    keywords: ['ai', 'matrix', 'pentest', 'scanner', 'mcp', 'tools'],
  },
  {
    path: '/threatintel/ai-vulns',
    label: 'AI Vulns',
    description: 'Realtime AI vulnerability tracking - EUVD, NVD, OSV watchlist, KEV overlap, EPSS scoring.',
    sectionLabel: 'Threat Intel · AI Security',
    group: 'threatintel',
    keywords: ['ai', 'vuln', 'cve', 'kev', 'epss', 'euvd', 'nvd', 'osv'],
  },
  {
    path: '/threatintel/ai-advisories',
    label: 'Advisories & Research',
    description: 'CVE firehose, tool releases, exploit PoCs, plus AI security research.',
    sectionLabel: 'Threat Intel · AI Security',
    group: 'threatintel',
    keywords: ['ai', 'advisory', 'release', 'exploit', 'research', 'hacktron'],
  },
  {
    path: '/threatintel/glasswing',
    label: 'Project Glasswing Ledger',
    description:
      "CVEs disclosed through Anthropic's AI vulnerability-discovery programme, with the project and weakness class the CVE record drops.",
    sectionLabel: 'Threat Intel · AI Security',
    group: 'threatintel',
    keywords: ['ai', 'glasswing', 'anthropic', 'disclosure', 'cve', 'ai-discovered', 'weakness', 'ecosystem'],
  },
  {
    path: '/threatintel/predictive/global-pulse',
    label: 'Global Pulse (shortcut)',
    description:
      "Shortcut into the Unified Globe's Global Pulse module — the live feed, layers and 3D/2D workbench now live on one page.",
    sectionLabel: 'Threat Intel · Predictive',
    group: 'threatintel',
  },
  {
    path: '/threatintel/globe',
    label: 'PANOPTICON Globe',
    description:
      'The single unified globe: live Pulse events, Global Hack Map breaches and patches, and freshly synced CyberView incidents on one 3D/2D map. Click any point for a dossier joining breach facts, ransomware claims, exploited and trending CVEs, patch guidance and source links.',
    sectionLabel: 'Threat Intel · Predictive',
    group: 'threatintel',
    keywords: [
      'globe',
      'unified',
      'situation room',
      'pulse',
      'hack map',
      'cyberview',
      'corroboration',
      'dashboard',
      'map',
    ],
  },
  {
    path: '/threatintel/global-hack-map',
    label: 'Situation Room (shortcut)',
    description:
      "Shortcut into the Unified Globe's situation-room module — breaches, evidence statuses, patch-now dock and stack checker.",
    sectionLabel: 'Threat Intel · Predictive',
    group: 'threatintel',
    keywords: ['hack', 'map', 'globe', 'breach', 'exploit', 'patch', 'status'],
  },
  {
    path: '/threatintel/predictive/threat-pulse',
    label: 'Threat Pulse',
    description: 'Live intel pulse - minute-by-minute indicator deltas and trending clusters.',
    sectionLabel: 'Threat Intel · Predictive',
    group: 'threatintel',
  },
  {
    path: '/threatintel/predictive/certstream',
    label: 'CertStream',
    description: 'Certificate transparency live feed.',
    sectionLabel: 'Threat Intel · Predictive',
    group: 'threatintel',
  },
  {
    path: '/threatintel/predictive/metrics',
    label: 'Metrics',
    description: 'Ten-panel metrics board.',
    sectionLabel: 'Threat Intel · Predictive',
    group: 'threatintel',
  },
  {
    path: '/threatintel/predictive/analytics',
    label: 'Analytics & Ops (alias)',
    description: 'Alias for the combined intel dashboard - program health, feed reliability, and snapshot metrics.',
    sectionLabel: 'Threat Intel · Predictive',
    group: 'threatintel',
    keywords: ['analytics', 'ops', 'dashboard', 'feed', 'reliability'],
  },
  {
    path: '/threatintel/predictive/predictions',
    label: 'Predictions',
    description: 'Threat predictions.',
    sectionLabel: 'Threat Intel · Predictive',
    group: 'threatintel',
  },
  {
    path: '/threatintel/predictive/predictive',
    label: 'Predictive',
    description: 'Predictive intelligence.',
    sectionLabel: 'Threat Intel · Predictive',
    group: 'threatintel',
  },
  {
    path: '/threatintel/detections/detections',
    label: 'Detections',
    description: 'Detection rule catalog.',
    sectionLabel: 'Threat Intel · Detections',
    group: 'threatintel',
  },
  {
    path: '/threatintel/detections/disarm',
    label: 'DISARM',
    description: 'DISARM framework.',
    sectionLabel: 'Threat Intel · Detections',
    group: 'threatintel',
  },
  {
    path: '/threatintel/detections/yara',
    label: 'YARA',
    description: 'YARA rule browser.',
    sectionLabel: 'Threat Intel · Detections',
    group: 'threatintel',
  },
  {
    path: '/threatintel/detections/signal',
    label: 'Signal',
    description: 'ThreatSignal RSS feed.',
    sectionLabel: 'Threat Intel · Detections',
    group: 'threatintel',
  },
  {
    path: '/threatintel/detection-wiki',
    label: 'Detection Wiki',
    description:
      'Mirrored detection.wiki — 15,957 Sigma/Elastic/Splunk/Kusto/YARA-L/Panther/Sublime rules mapped to 218 ATT&CK techniques, 1,518 Windows providers, 426 Security-Auditing events, 17 platforms, 6 labs.',
    sectionLabel: 'Threat Intel · Detections',
    group: 'threatintel',
    keywords: [
      'detection.wiki',
      'sigma',
      'elastic',
      'splunk',
      'kusto',
      'yara-l',
      'panther',
      'sublime',
      'att&ck',
      'windows',
      'security-auditing',
      'platforms',
      'labs',
    ],
  },
  {
    path: '/threatintel/phishing/phish',
    label: 'Phish Feed',
    description: 'Phishing feed aggregation.',
    sectionLabel: 'Threat Intel · Phishing',
    group: 'threatintel',
  },
  {
    path: '/threatintel/phishing/urls',
    label: 'Wordlists',
    description: 'Phishing wordlists.',
    sectionLabel: 'Threat Intel · Phishing',
    group: 'threatintel',
  },
  {
    path: '/threatintel/phishing/scam',
    label: 'Scam Watch',
    description: 'Scam watch and monitoring.',
    sectionLabel: 'Threat Intel · Phishing',
    group: 'threatintel',
  },
  {
    path: '/threatintel/supply-chain',
    label: 'Supply Chain Hub',
    description: 'Supply-chain attack tracking, malicious package feeds, and intelligence.',
    sectionLabel: 'Threat Intel · Supply Chain',
    group: 'threatintel',
    keywords: ['supply', 'chain', 'attacks', 'feed', 'ossf', 'malicious', 'packages'],
  },
  {
    path: '/threatintel/external/external',
    label: 'External',
    description: 'External resources directory.',
    sectionLabel: 'Threat Intel · External',
    group: 'threatintel',
  },
  {
    path: '/threatintel/external/awesome',
    label: 'Awesome Lists',
    description: 'Awesome security lists.',
    sectionLabel: 'Threat Intel · External',
    group: 'threatintel',
  },
  {
    path: '/threatintel/feeds/threatcluster',
    label: 'ThreatCluster Feeds',
    description:
      'Replicated ThreatCluster feeds - top 50 trending threat clusters, CVE vulnerabilities, exploits with public PoCs, dark-web ransomware victims, a high-confidence IOC blocklist ready for firewall blocklists, and a MISP event manifest.',
    sectionLabel: 'Threat Intel · Feeds',
    group: 'threatintel',
    keywords: ['threatcluster', 'feed', 'cluster', 'exploits', 'dark-web', 'victims', 'ioc', 'blocklist', 'misp'],
  },
  {
    path: '/threatintel/feeds/threatcluster/entities',
    label: 'ThreatCluster Entity Intelligence',
    description:
      'Derived entity profiles from ThreatCluster data - threat actors via MISP galaxy attribution, ransomware groups and the sectors they hit, malware families, and CVEs - each with mention frequency by day, recent activity, and a weighted co-occurrence relationship graph.',
    sectionLabel: 'Threat Intel · Feeds',
    group: 'threatintel',
    keywords: ['threatcluster', 'entity', 'actor', 'group', 'malware', 'cve', 'sector', 'profile', 'relationship'],
  },
  {
    path: '/threatintel/feeds/threaticon',
    label: 'Threaticon',
    description:
      'Replicated threaticon.com STIX 2.1 intelligence - threat-actor catalog with MITRE ATT&CK attribution, a malware family dictionary, detection-coverage dataset with per-tactic rule counts, and a country-level origin vs targeted threat map.',
    sectionLabel: 'Threat Intel · Feeds',
    group: 'threatintel',
    keywords: [
      'threaticon',
      'actor',
      'malware',
      'stix',
      'coverage',
      'detection',
      'tactic',
      'technique',
      'mitre',
      'map',
    ],
  },
  {
    path: '/threatintel/feeds/dphish',
    label: 'dPhish Phishing Feed',
    description:
      'Public dPhish TAXII 2.1 phishing indicator feed - malicious domains, phishing URLs, sender IPs, phone numbers, and attachment detection rules, with active/revoked status, confidence, STIX patterns, and validity windows.',
    sectionLabel: 'Threat Intel · Feeds',
    group: 'threatintel',
    keywords: ['dphish', 'phishing', 'taxii', 'stix', 'domain', 'url', 'ioc', 'indicator', 'attachment', 'feed'],
  },
  {
    path: '/threatintel/feeds/offseq',
    label: 'OffSeq Threat Radar',
    description:
      'Aggregated threat-intel feed from radar.offseq.com - ~40 upstream sources, AI-enriched summaries, KEV correlation, and Mirage honeypot exploitation telemetry, with severity, CVSS, CVE ids, and tags.',
    sectionLabel: 'Threat Intel · Feeds',
    group: 'threatintel',
    keywords: ['offseq', 'radar', 'threat', 'feed', 'cve', 'kev', 'ai', 'exploitation', 'mirage', 'malware', 'breach'],
  },
  {
    path: '/threatintel/feeds/ctiwatch',
    label: 'CTIWatch',
    description:
      'CTIWatch public threat-intel database - 2M+ IOCs with confidence scoring, 400k+ CVEs, 4k+ KEV, 10k+ threat actors, 35k+ ransomware victims, and active campaigns, with source attribution.',
    sectionLabel: 'Threat Intel · Feeds',
    group: 'threatintel',
    keywords: ['ctiwatch', 'ioc', 'cve', 'kev', 'threat actor', 'victim', 'ransomware', 'campaign', 'feed'],
  },
  {
    path: '/threatintel/feeds/destroylist',
    label: 'Destroylist Blacklist',
    description:
      'Phishing & scam domain blacklist (phishdestroy/destroylist, MIT) - curated primary feed with local membership checks, root-domain search, DNS-active counts, and a Pi-hole/AdGuard-ready roots.txt subscription.',
    sectionLabel: 'Threat Intel · Feeds',
    group: 'threatintel',
    keywords: [
      'destroylist',
      'phishdestroy',
      'blacklist',
      'blocklist',
      'phishing',
      'scam',
      'domain',
      'pihole',
      'adguard',
    ],
  },
  {
    path: '/threatintel/cairn',
    label: 'CAIRN AI-Malware Rules',
    description:
      'Cisco-Talos Cognitive Artifact Intelligence Research Network (MIT) - 26 tiered YARA rules (T1/T2/T3) over VT-metadata scan text, 27 acquisition channels, A0-A11 archetypes, 10 AI-malware family reports, edge scanner.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
    keywords: ['cairn', 'cisco', 'talos', 'ai malware', 'yara', 'llm', 'promptlock', 'family', 'archetype', 'scanner'],
  },
  {
    path: '/threatintel/orca',
    label: 'ORCA AI Incident Archive',
    description:
      'Open database of real-world AI agent security incidents (CC BY 4.0) - 417 records from 2024-12 to 2026-11, triaged by kind, real_harm and ai_involvement; timeline, critical view, stats, upstream commit feed, and clickable primary sources for every record.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
    keywords: [
      'orca',
      'ai incident',
      'ai agent incident',
      'incident archive',
      'real harm',
      'ai involvement',
      'llm security',
      'agentic security',
      'prompt injection',
      'supply chain',
      'threat intelligence',
    ],
  },
  {
    path: '/threatintel/agentic-attacks',
    label: 'Agentic Attack Detections',
    description:
      'ThreatDefence open detection corpus (MIT) for 82 AI-agent attack frameworks - KQL hunts, Sigma, Suricata, YARA, 1,838 sourced indicators and a scored ATT&CK navigator layer.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
    keywords: [
      'agentic attack detections',
      'threatdefence',
      'artex',
      'cairn',
      'pentagi',
      'hexstrike',
      'agentic ai',
      'ai agent attack',
      'detection engineering',
      'kql hunt',
      'sigma',
      'suricata',
      'yara',
      'ioc',
      'attack framework',
    ],
  },
  {
    path: '/threatintel/promptintel',
    label: 'PromptIntel · IoPC',
    description:
      'Indicators of Prompt Compromise (IoPC): 9 domains and 35 techniques mapped to OWASP LLM, OWASP Agentic, MITRE ATLAS, Google SAIF, CSA AARM and NIST AI RMF, plus live adversarial-prompt and agent-protection feeds.',
    sectionLabel: 'Threat Intel · AI Security',
    group: 'threatintel',
    keywords: [
      'promptintel',
      'iopc',
      'indicators of prompt compromise',
      'prompt injection',
      'agent attack',
      'owasp llm',
      'mitre atlas',
      'nova rule',
      'agent scanner',
    ],
  },
  {
    path: '/threatintel/atomic-red-team',
    label: 'Atomic Red Team',
    description:
      'Atomic Red Team ATT&CK test catalog mirrored from redcanaryco/atomic-red-team (MIT) - 353 techniques and 1,950 test descriptions with platforms and executor metadata, each deep-linked upstream.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
    keywords: [
      'atomic red team',
      'art',
      'atomic tests',
      'attack emulation',
      'mitre attack',
      'detection engineering',
      'powershell',
      'purple team',
      'atomicredteam.io',
    ],
  },
  {
    path: '/threatintel/hacking-incidents',
    label: 'AI Hacking Incidents',
    description:
      'Sourced ledger of cyberattacks where AI use is stated or credibly suspected (hackingincidents.ai) - 286 graded reports from 2023 to 2026, with evidence grade, autonomy, models, primary sources and month-by-month stats.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
    keywords: [
      'hacking incidents',
      'hackingincidents.ai',
      'ai hacking',
      'ai cyberattack',
      'incident ledger',
      'evidence grade',
      'confirmed',
      'suspected',
      'agentic intrusion',
      'deepfake fraud',
    ],
  },
  {
    path: '/threatintel/offsec-harnesses',
    label: 'Offsec Harness Index',
    description:
      'Open-source offensive-AI agent harnesses (offsecharnesses.ai) - 154 tracked, 14 seen in real attacks, with confirmed/observed tiers, named actors, quoted source lines, GitHub facts and a primary-report library.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
    keywords: [
      'offsec harness',
      'offsecharnesses.ai',
      'offensive ai',
      'agentic pentest',
      'artex',
      'cairn',
      'pentestgpt',
      'strix',
      'harness index',
      'ai red team',
    ],
  },
  {
    path: '/threatintel/kitploit',
    label: 'Kitploit Directory',
    description:
      'Replicated crawl of kitploit.com/en - newest security tools, CVE exploit evidence cards and three public RSS feeds, mirrored from HTML and feeds only because the upstream robots.txt disallows its JSON API.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
    keywords: [
      'kitploit',
      'tool directory',
      'cve evidence',
      'exploit cards',
      'pentest tools',
      'rss feeds',
      'repository mirror',
      'robots compliant',
    ],
  },
  {
    path: '/threatintel/mmd',
    label: 'MMD Toolkit',
    description:
      'MalwareMustDie (MMD) shared codes & tools collection - 228 malware-analysis files across 12 language directories (Python, Bash, Perl, radare2, slides, wiki), plus a recent upstream commit activity feed. Metadata only; every file deep-links upstream.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
    keywords: [
      'mmd',
      'malwaremustdie',
      'malware analysis',
      'toolkit',
      'radare2',
      'malware tools',
      'incident response',
      'blue team',
      'detection tooling',
    ],
  },
  {
    path: '/threatintel/rulehound',
    label: 'Rulehound Detection Catalog',
    description:
      'Searchable catalog of ~12,000 MITRE ATT&CK detection rules from Sigma, Splunk, Elastic, Sublime, Panther and Anvilogic, mirrored from a public Google Sheet. Filter by tactic, technique, severity, source or platform; every rule deep-links upstream.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
    keywords: [
      'rulehound',
      'detection rules',
      'sigma rules',
      'mitre attack',
      'attack catalog',
      'technique',
      'tactic',
      'blue team',
      'searchable catalog',
    ],
  },
  {
    path: '/threatintel/darknyx',
    label: 'DarkNyx Replica',
    description:
      'Working in-site replica of darknyx.com - dark web search, ransomware leak tracking, public Telegram channels, marketplace price signals, onion directory, safety checkers and crypto address screening, built from a bounded factual sample with every record deep-linked upstream.',
    sectionLabel: 'Threat Intel · OSINT',
    group: 'threatintel',
    keywords: [
      'darknyx',
      'dark web search',
      'onion directory',
      'ransomware victims',
      'telegram channels',
      'marketplace trends',
      'safety guide',
      'sanctions address check',
    ],
  },
  {
    path: '/threatintel/security-context',
    label: 'SecurityContext',
    description:
      'Keyless live security context for open-source repositories, packages, NVD products, CVEs and software stacks — dependencies, advisories, exploitation signals, security-fix history and leaked secrets. Cached behind the platform API.',
    sectionLabel: 'Threat Intel · Supply Chain',
    group: 'threatintel',
    keywords: [
      'securitycontext',
      'supply chain',
      'software composition',
      'package advisories',
      'repository risk',
      'stack check',
      'cve enrichment',
    ],
  },
  {
    path: '/threatintel/nova',
    label: 'NOVA Prompt Hunting',
    description:
      'Prompt pattern matching (Nova-Hunting, MIT) - 69 .nov rules hunting jailbreaks, injections, and exfiltration prompts; edge keyword scanner with fail-closed semantics/LLM gates; 4-category threat taxonomy.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
    keywords: ['nova', 'prompt', 'jailbreak', 'injection', 'prompt hunting', 'llm security', 'scanner', 'taxonomy'],
  },
  {
    path: '/threatintel/ai-playbook',
    label: 'AI Security Playbook',
    description:
      'Taxonomy layer from aisecurity.zone - 8 system divisions across 44 chapters and 20 risk identifiers (OWASP LLM01-10 + Agentic Security Index ASI01-10), with cited CVEs joined to CISA KEV. Structure and identifiers only; upstream declares no reuse licence, so every card deep-links to the original.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
    keywords: [
      'ai security',
      'playbook',
      'taxonomy',
      'owasp llm',
      'llm01',
      'agentic',
      'asi01',
      'prompt injection',
      'risk id',
      'aisecurity.zone',
    ],
  },
  {
    path: '/threatintel/denali',
    label: 'Denali AI Security',
    description:
      'Evidence-led AI security reference (transilienceai, Apache-2.0) - 9 deterministic issue/detection rules, 16-kind asset taxonomy with coverage states, 38 architecture ADRs, stateless runtime-activity evaluation.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
    keywords: ['denali', 'ai security', 'evidence', 'adr', 'coverage', 'runtime detection', 'taxonomy'],
  },
  {
    path: '/threatintel/feeds/living-threat',
    label: 'Living Threat Repository',
    description:
      'Real-world incidents continuously mapped to MITRE ATT&CK tactics and techniques - per-kill-chain-stage analyses with detection and remediation notes, CVEs, threat actors, tools, priority scoring, diamond model, and hunt-pack guidance.',
    sectionLabel: 'Threat Intel · Feeds',
    group: 'threatintel',
    keywords: [
      'living threat',
      'mitre',
      'attack',
      'incident',
      'tactic',
      'technique',
      'kill chain',
      'detection',
      'remediation',
      'cve',
      'actor',
    ],
  },
  {
    path: '/threatintel/feeds/malwareanalyzer',
    label: 'MalwareAnalyzer by Cyble',
    description:
      'Free keyless multi-engine malware analysis from MalwareAnalyzer by Cyble - live malicious and newly-observed URL feeds with verdicts and scores, plus on-demand IOC reputation lookups across a 70k+ public sample corpus.',
    sectionLabel: 'Threat Intel · Feeds',
    group: 'threatintel',
    keywords: ['malwareanalyzer', 'cyble', 'malware', 'url', 'verdict', 'reputation', 'ioc', 'scan', 'detonation'],
  },
  {
    path: '/threatintel/feeds/cve-now',
    label: 'CVE.now Wire',
    description:
      'Free public vulnerability feed merging CVE List, NVD, CISA KEV, GitHub Advisories, OSV, ENISA EUVD, FIRST EPSS, Exploit-DB, Metasploit, Nuclei and PoC-in-GitHub into one deduplicated entry per CVE, with severity, CVSS, fix availability and affected product.',
    sectionLabel: 'Threat Intel · Feeds',
    group: 'threatintel',
    keywords: [
      'cve now',
      'cvenow',
      'aggregate',
      'deduplicated',
      'vulnerability feed',
      'kev',
      'epss',
      'poc',
      'exploit-db',
      'nuclei',
      'metasploit',
    ],
  },
  {
    path: '/threatintel/feeds/incident-desk',
    label: 'Incident Desk',
    description:
      'Emergency briefings on live security incidents through an identity lens - machine identity, CA misissuance, identity supply chains, secret management failures, AI-key theft. Replicated from the iamnicholasmartin.co.uk RSS feed.',
    sectionLabel: 'Threat Intel · Feeds',
    group: 'threatintel',
    keywords: [
      'incident desk',
      'incident',
      'identity',
      'machine identity',
      'ca',
      'certificate',
      'secrets',
      'briefing',
      'rss',
    ],
  },
  {
    path: '/threatintel/feeds/threatfeeds',
    label: 'Threat Feeds',
    description: 'Threat intelligence feeds.',
    sectionLabel: 'Threat Intel · Feeds',
    group: 'threatintel',
  },
  {
    path: '/threatintel/feeds/mythreatintel',
    label: 'MyThreatIntel',
    description: 'MyThreatIntel feed.',
    sectionLabel: 'Threat Intel · Feeds',
    group: 'threatintel',
  },
  {
    path: '/threatintel/infra/cloud',
    label: 'Cloud',
    description: 'Cloud threat landscape.',
    sectionLabel: 'Threat Intel · Infra',
    group: 'threatintel',
  },
  {
    path: '/threatintel/infra/infra',
    label: 'Infrastructure',
    description: 'Infrastructure intelligence.',
    sectionLabel: 'Threat Intel · Infra',
    group: 'threatintel',
  },
  {
    path: '/threatintel/infra/webamon',
    label: 'Webamon',
    description: 'Web asset monitoring.',
    sectionLabel: 'Threat Intel · Infra',
    group: 'threatintel',
  },
  {
    path: '/threatintel/webamon-dtb',
    label: 'Webamon DTB',
    description:
      'Web asset monitoring daily threat briefings - tracked campaigns, KPIs, infrastructure movements, and phishing clusters.',
    sectionLabel: 'Threat Intel · Infra',
    group: 'threatintel',
    keywords: ['webamon', 'dtb', 'daily threat briefing', 'phishing', 'web asset monitoring'],
  },
  {
    path: '/threatintel/pcmedicalist',
    label: 'PCMedicalist Feed',
    description:
      'Daily security-intel digest from the PCMedicalist Intelligence Network - 38+ feeds deduplicated into an 11-layer taxonomy with trust scoring, CVE tracking, and AI-security coverage.',
    sectionLabel: 'Threat Intel · Infra',
    group: 'threatintel',
    keywords: ['pcmedicalist', 'digest', 'cve', 'kev', 'ai security', 'vulnerability intel', 'daily brief'],
  },
  {
    path: '/threatintel/infra/domain',
    label: 'Domain',
    description: 'Domain monitoring and tracking.',
    sectionLabel: 'Threat Intel · Infra',
    group: 'threatintel',
  },
  {
    path: '/threatintel/wiki/wiki',
    label: 'Wiki',
    description: 'Threat intelligence wiki.',
    sectionLabel: 'Threat Intel · Knowledge',
    group: 'threatintel',
  },
  {
    path: '/threatintel/wiki/mitre',
    label: 'MITRE',
    description: 'MITRE ATT&CK matrix.',
    sectionLabel: 'Threat Intel · Knowledge',
    group: 'threatintel',
  },
  {
    path: '/threatintel/wiki/threat-led-defence',
    label: 'Threat Led Defence (BS5055)',
    description: 'UK NCSC cyber resilience standard: understand threats, design controls, validate controls.',
    sectionLabel: 'Threat Intel · Knowledge',
    group: 'threatintel',
  },
  {
    path: '/threatintel/wiki/f3ead',
    label: 'F3EAD',
    description: 'F3EAD intelligence framework.',
    sectionLabel: 'Threat Intel · Knowledge',
    group: 'threatintel',
  },
  {
    path: '/threatintel/wiki/f2t2ea',
    label: 'F2T2EA',
    description: 'F2T2EA joint targeting cycle framework.',
    sectionLabel: 'Threat Intel · Knowledge',
    group: 'threatintel',
  },
  {
    path: '/threatintel/wiki/ooda',
    label: 'OODA Loop',
    description: 'OODA decision cycle framework.',
    sectionLabel: 'Threat Intel · Knowledge',
    group: 'threatintel',
  },
  {
    path: '/threatintel/wiki/kill-chain-v2',
    label: 'Kill Chain v2',
    description: 'Cyber Kill Chain v2 - 7-phase chain plus lateral movement and campaign overlay.',
    sectionLabel: 'Threat Intel · Knowledge',
    group: 'threatintel',
  },
  {
    path: '/threatintel/wiki/unified-kill-chain',
    label: 'Unified Kill Chain',
    description: 'Unified Kill Chain - 18 phases across In / Through / Out cycles.',
    sectionLabel: 'Threat Intel · Knowledge',
    group: 'threatintel',
  },
  {
    path: '/threatintel/wiki/insider',
    label: 'Insider',
    description: 'Insider threat matrix.',
    sectionLabel: 'Threat Intel · Knowledge',
    group: 'threatintel',
  },
  {
    path: '/threatintel/wiki/owasp',
    label: 'OWASP AI',
    description: 'OWASP AI security landscape.',
    sectionLabel: 'Threat Intel · Knowledge',
    group: 'threatintel',
  },
  {
    path: '/threatintel/wiki/llm',
    label: 'LLM Atlas',
    description: 'LLM threat atlas.',
    sectionLabel: 'Threat Intel · Knowledge',
    group: 'threatintel',
  },
  {
    path: '/threatintel/malware/iocs',
    label: 'IOCs',
    description: 'Malware IOC feeds.',
    sectionLabel: 'Threat Intel · Malware',
    group: 'threatintel',
  },
  {
    path: '/threatintel/malware/sandbox',
    label: 'Sandbox',
    description: 'Malware sandbox analysis.',
    sectionLabel: 'Threat Intel · Malware',
    group: 'threatintel',
  },
  {
    path: '/threatintel/malware/malpedia',
    label: 'Malpedia',
    description: 'Malpedia malware encyclopedia.',
    sectionLabel: 'Threat Intel · Malware',
    group: 'threatintel',
  },
  {
    path: '/threatintel/malware/maltrail',
    label: 'Maltrail',
    description: 'Maltrail detection trails.',
    sectionLabel: 'Threat Intel · Malware',
    group: 'threatintel',
  },
  {
    path: '/threatintel/osint/framework',
    label: 'Framework',
    description: 'OSINT framework browser.',
    sectionLabel: 'Threat Intel · OSINT',
    group: 'threatintel',
  },
  {
    path: '/threatintel/osint/cli',
    label: 'CLI Tools',
    description: 'CLI tools catalog.',
    sectionLabel: 'Threat Intel · OSINT',
    group: 'threatintel',
  },
  {
    path: '/threatintel/osint/map',
    label: 'Country Map',
    description: 'Country-based OSINT map.',
    sectionLabel: 'Threat Intel · OSINT',
    group: 'threatintel',
  },
  {
    path: '/threatintel/osint/toolbox',
    label: 'Toolbox',
    description: 'Curated security toolbox.',
    sectionLabel: 'Threat Intel · OSINT',
    group: 'threatintel',
  },
  {
    path: '/threatintel/osint/certs',
    label: 'Free Cert Courses',
    description: 'Free certification tracks mirrored from Syberseeker’s start.me hub.',
    sectionLabel: 'Threat Intel · OSINT',
    group: 'threatintel',
  },
  {
    path: '/threatintel/osint/secops',
    label: 'SecOps',
    description: 'SecOps tools catalog.',
    sectionLabel: 'Threat Intel · OSINT',
    group: 'threatintel',
  },
  {
    path: '/threatintel/osint/threat-actor-monitor',
    label: 'Threat Actor Monitor',
    description: 'Real-time APT monitoring across 30 OSINT feeds with MITRE ATT&CK + Kill Chain mapping.',
    sectionLabel: 'Threat Intel · OSINT',
    group: 'threatintel',
  },
  {
    path: '/threatintel/osint/directory',
    label: 'Directory',
    description: 'OSINT directory - categorized tool listings and investigative resources.',
    sectionLabel: 'Threat Intel · OSINT',
    group: 'threatintel',
  },
  {
    path: '/threatintel/osint/github-repos',
    label: 'The OSINT Toolbox',
    description: 'All 35 The-Osint-Toolbox GitHub repos + 2,000 tool links in one searchable directory.',
    sectionLabel: 'Threat Intel · OSINT',
    group: 'threatintel',
    keywords: ['osint', 'github', 'toolbox', 'cqcore', 'tool', 'directory', 'repositories', 'links'],
  },
  {
    path: '/threatintel/osint/cheyenne',
    label: 'Cheyenne EO Board',
    description:
      'Working in-site replica of MJCruickshank/cheyenne: 244 tracked imaging satellites across 23 fleets, live SGP4 positions, ground tracks, sensor swaths, a time machine and 24-hour pass prediction over any place.',
    sectionLabel: 'Threat Intel · OSINT',
    group: 'threatintel',
    keywords: ['cheyenne', 'satellite', 'earth observation', 'imagery', 'osint', 'ais', 'firms'],
  },
  {
    path: '/threatintel/artex',
    label: 'ARTEX Tracker',
    description:
      'Daily mirror of artexintel.com — AI-nexus attack and tool events with 2,700+ defanged IoCs, exposure hits and an event timeline.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
    keywords: ['artex', 'ai threats', 'nexus', 'ioc', 'exposure', 'attack events', 'tracker'],
  },
  {
    path: '/threatintel/cig-portal',
    label: 'CIG Ransomware Portal',
    description:
      'Mirror of the CIG ransomware portal — 500+ groups with affiliates, victims, notes and ransomware chains.',
    sectionLabel: 'Threat Intel · Detection',
    group: 'threatintel',
    keywords: ['cig', 'ransomware', 'portal', 'affiliates', 'victims', 'chains', 'mbsd'],
  },
  {
    path: '/threatintel/osint/ax-tools',
    label: 'AX Tool Directory',
    description:
      'Mirror of tools.axi68.com — 200+ OSINT and security tools across 24 categories with free/paid filters.',
    sectionLabel: 'Threat Intel · OSINT',
    group: 'threatintel',
    keywords: ['axi68', 'ax tools', 'osint', 'tool directory', 'free', 'paid', 'catalog'],
  },
  {
    path: '/threatintel/cti-bookmarks',
    label: 'CTI Bookmarks',
    description:
      'Curated open-source CTI links across Operational/Tactical/Strategic/Tools, tagged by platform integration status.',
    sectionLabel: 'Threat Intel · OSINT',
    group: 'threatintel',
    keywords: ['bookmarks', 'cti links', 'resources', 'reading list'],
  },
  {
    path: '/threatintel/research-hub/reports',
    label: 'Reports',
    description: 'Intelligence reports.',
    sectionLabel: 'Threat Intel · Research',
    group: 'threatintel',
  },
  {
    path: '/threatintel/research-hub/ai',
    label: 'AI Reports',
    description: 'AI-generated reports.',
    sectionLabel: 'Threat Intel · Research',
    group: 'threatintel',
  },
  {
    path: '/threatintel/research-hub/agentic',
    label: 'Agentic Reports',
    description: 'Cross-source correlated threat intelligence analyses.',
    sectionLabel: 'Threat Intel · Research',
    group: 'threatintel',
  },
  {
    path: '/threatintel/research-hub/writeups',
    label: 'Write-ups',
    description: 'Security write-ups.',
    sectionLabel: 'Threat Intel · Research',
    group: 'threatintel',
  },
  {
    path: '/threatintel/research-hub/signal',
    label: 'Signal',
    description: 'Research signal feed.',
    sectionLabel: 'Threat Intel · Research',
    group: 'threatintel',
  },
  {
    path: '/threatintel/research-hub/redhunt',
    label: 'RedHunt',
    description: 'RedHunt Labs insights.',
    sectionLabel: 'Threat Intel · Research',
    group: 'threatintel',
  },
  {
    path: '/threatintel/research-hub/redhunt-labs',
    label: 'RedHunt Labs',
    description: 'RedHunt Labs research.',
    sectionLabel: 'Threat Intel · Research',
    group: 'threatintel',
  },
  {
    path: '/threatintel/research-hub/volexity',
    label: 'Volexity',
    description: 'Volexity threat intelligence.',
    sectionLabel: 'Threat Intel · Research',
    group: 'threatintel',
  },
  {
    path: '/threatintel/research-hub/post',
    label: 'Post',
    description: 'Individual research post.',
    sectionLabel: 'Threat Intel · Research',
    group: 'threatintel',
  },
  {
    path: '/threatintel/research-hub/attack-flow',
    label: 'Attack Flow',
    description: 'Attack flow library.',
    sectionLabel: 'Threat Intel · Research',
    group: 'threatintel',
  },
  {
    path: '/threatintel/flowviz',
    label: 'FlowViz',
    description: 'AI attack-flow visualizer - report URL or text to ATT&CK graph with PNG, STIX, and .afb export.',
    sectionLabel: 'Threat Intel · Research',
    group: 'threatintel',
  },
  {
    path: '/threatintel/research-hub/campaign-gen',
    label: 'Campaign Gen',
    description: 'Campaign generator.',
    sectionLabel: 'Threat Intel · Research',
    group: 'threatintel',
  },
  {
    path: '/threatintel/research-hub/knowledge',
    label: 'Knowledge',
    description: 'Knowledge graph.',
    sectionLabel: 'Threat Intel · Research',
    group: 'threatintel',
  },
  {
    path: '/threatintel/research-hub/ach',
    label: 'ACH',
    description: 'Analysis of competing hypotheses.',
    sectionLabel: 'Threat Intel · Research',
    group: 'threatintel',
  },
  {
    path: '/threatintel/social/firehose',
    label: 'Firehose',
    description: 'Multi-platform social media firehose.',
    sectionLabel: 'Threat Intel · Social',
    group: 'threatintel',
  },
  {
    path: '/threatintel/social/news',
    label: 'Tech News',
    description: 'Tech and AI news aggregation.',
    sectionLabel: 'Threat Intel · Social',
    group: 'threatintel',
  },
  {
    path: '/threatintel/social/crypto-scam',
    label: 'Crypto Scam',
    description: 'Crypto scam feed.',
    sectionLabel: 'Threat Intel · Social',
    group: 'threatintel',
  },
  {
    path: '/threatintel/tools/copilot',
    label: 'Copilot',
    description: 'AI copilot chat.',
    sectionLabel: 'Threat Intel · Tools',
    group: 'threatintel',
  },
  // NOTE: the old /threatintel/tools/mcp entry was removed — the MCP Tools
  // Explorer merged into /threatintel/mcp-search (single canonical MCP page,
  // with the per-tool reference table). The old URL 301s via App.tsx REDIRECTS.
  {
    path: '/threatintel/tools/stix-hub',
    label: 'STIX Hub',
    description: 'STIX 2.1 bundle browsing, IP enrichment, and API access.',
    sectionLabel: 'Threat Intel · Tools',
    group: 'threatintel',
    keywords: ['stix', 'bundle', 'browser', 'ip', 'enrichment'],
  },
  {
    path: '/threatintel/cves?tab=kev',
    label: 'CISA KEV Catalog',
    description: 'Search the CISA Known Exploited Vulnerabilities catalog (tab of CVE Intel).',
    sectionLabel: 'Threat Intel · CVEs',
    group: 'threatintel',
  },
  {
    path: '/threatintel/tools/graph',
    label: 'Graph',
    description: 'Relationship graph.',
    sectionLabel: 'Threat Intel · Tools',
    group: 'threatintel',
  },
  {
    path: '/threatintel/tools/directory',
    label: 'Directory',
    description: 'Tools directory - browse all available threat-intel tools by category.',
    sectionLabel: 'Threat Intel · Tools',
    group: 'threatintel',
  },
  {
    path: '/threatintel/tools/tg-intel-search',
    label: 'TG Intel Search',
    description: 'Boolean search across Telegram messages - AND/OR/NOT, field qualifiers, IOC extraction.',
    sectionLabel: 'Threat Intel · Tools',
    group: 'threatintel',
  },
  {
    path: '/threatintel/tools/darknet-intel',
    label: 'Darknet Intel',
    description:
      'Deep darknet intelligence - 22+ sources including GreyNoise, Pulsedive, Vulners, AbuseIPDB, ransomware.live, HIBP, ThreatFox, MalwareBazaar, OTX, and Hybrid Analysis.',
    sectionLabel: 'Threat Intel · Tools',
    group: 'threatintel',
    keywords: [
      'darknet',
      'intel',
      'greynoise',
      'pulsedive',
      'vulners',
      'abuseipdb',
      'ransomware',
      'hibp',
      'threatfox',
      'malwarebazaar',
      'otx',
      'hybrid analysis',
    ],
  },
  {
    path: '/threatintel/tools/socradar-tools',
    label: 'Tactical Radar Tools',
    description: 'DDoS intelligence, FortiGate breach check, healthcare breach tracking.',
    sectionLabel: 'Threat Intel · Tools',
    group: 'threatintel',
  },
  {
    path: '/threatintel/tools/stix-bundles',
    label: 'STIX Bundles API',
    description: 'PostgREST-style STIX 2.1 bundle query interface.',
    sectionLabel: 'Threat Intel · Tools',
    group: 'threatintel',
    keywords: ['stix', 'bundle', 'postgrest', 'query', 'threat actor', 'malware'],
  },
  {
    path: '/threatintel/cves/cves',
    label: 'CVE Intel',
    description:
      'Plain-English tldrcve verdicts, RDIntel corpus stats, cves.io attention ranking, top threats and recent CVEs.',
    sectionLabel: 'Threat Intel · CVEs',
    group: 'threatintel',
    keywords: [
      'cve',
      'vulnerability',
      'rdintel',
      'cves.io',
      'offseq',
      'tldrcve',
      'plain english',
      'scare-o-meter',
      'cvss',
      'epss',
      'kev',
      'exploit',
      'poc',
    ],
  },
  {
    path: '/threatintel/cves/cantina',
    label: 'Cantina Intel',
    description: 'Maintainer-published GHSA/CVE advisories from seven public Cantina Atom feeds, before GitHub review.',
    sectionLabel: 'Threat Intel · CVEs',
    group: 'threatintel',
    keywords: ['cantina', 'ghsa', 'advisory', 'early warning', 'npm', 'pypi', 'maven', 'exploited', 'epss'],
  },
  {
    path: '/threatintel/cves/tic-sg',
    label: 'tic.sg Advisories',
    description: 'TLP:CLEAR advisories with upstream CVSS, EPSS, CISA KEV flags and multi-SIEM detection coverage.',
    sectionLabel: 'Threat Intel · CVEs',
    group: 'threatintel',
    keywords: ['tic.sg', 'tlp:clear', 'advisory', 'kev', 'epss', 'sigma', 'sentinel', 'detection coverage'],
  },
  {
    path: '/threatintel/cves/secureflow',
    label: 'SecureFlow',
    description:
      'Aggregated security article stream from Chinese communities, HackerOne and ZDI, with CVE title mentions.',
    sectionLabel: 'Threat Intel · CVEs',
    group: 'threatintel',
    keywords: ['secureflow', 'rss', 'aggregator', 'hackerone', 'zdi', 'feed', 'cve'],
  },
  {
    path: '/threatintel/ai-cti-feed',
    label: 'GenAI Threat Intel',
    description:
      'OWASP GenAI Threat Intelligence Initiative — 162 AI-using/AI-attacking actors and 121 techniques mirrored from the public STIX 2.1 feed.',
    sectionLabel: 'Threat Intel · AI Security',
    group: 'threatintel',
    keywords: ['owasp', 'genai', 'stix', 'threat actors', 'category a', 'category b', 'atlas', 'aithreatintelfeed'],
  },
  {
    path: '/threatintel/research-projects',
    label: 'Research Projects',
    description:
      'Grid-STIX electrical-grid STIX ontology (GPL-3.0) and ARTEX-CC MCP pentest bridge (AGPL-3.0) — metadata and upstream links.',
    sectionLabel: 'Threat Intel · Reference',
    group: 'threatintel',
    keywords: ['grid-stix', 'artex-cc', 'ontology', 'stix', 'mcp', 'pentest', 'research'],
  },
  {
    path: '/threatintel/threat-feed-catalog',
    label: 'Threat Feed Catalog',
    description:
      'MIT-licensed catalog of 181 security RSS feeds in 15 categories from jozeta/ThreatFeed, with direct subscribe links.',
    sectionLabel: 'Threat Intel · Sources',
    group: 'threatintel',
    keywords: ['rss', 'feeds', 'newsreader', 'security news', 'threatfeed', 'jozeta'],
  },
  {
    path: '/threatintel/threatfeed-reader',
    label: 'ThreatFeed Reader',
    description:
      'Working in-site port of the MIT ThreatFeed newsreader: 2,197 security dispatches with newspaper/list layouts, filters and local bookmarks.',
    sectionLabel: 'Threat Intel · Sources',
    group: 'threatintel',
    keywords: ['threatfeed', 'newsreader', 'dispatches', 'newspaper', 'bookmarks', 'watchlist'],
  },
  {
    path: '/threatintel/recon-sources',
    label: 'Recon Sources',
    description:
      'Twelve external recon/OSINT surfaces: CC0 asset-discovery mirror, AI-honeypot feed, live offensive.agency + ScanMalware APIs, MaxIntel, OSINT.link, vulnlookup.',
    sectionLabel: 'Threat Intel · Sources',
    group: 'threatintel',
    keywords: [
      'asset-discovery',
      'artexpot',
      'honeypot',
      'offensive.agency',
      'scanmalware',
      'maxintel',
      'osint.link',
      'vulnlookup',
      'recon',
    ],
  },
  {
    path: '/threatintel/vulnology',
    label: 'Vulnology',
    description:
      'Metadata mirror of the Lean 4 system that machine-checks CWE vulnerability claims — 860 formalized weaknesses, 1,042 parent proofs and counterexample boundaries.',
    sectionLabel: 'Threat Intel · Formal Methods',
    group: 'threatintel',
    keywords: ['vulnology', 'lean 4', 'cwe', 'formal verification', 'chainreactors', 'proof'],
  },
  {
    path: '/dfir/darkus',
    label: 'Darkus',
    description:
      'Working in-site port of the Darkus onion searcher: Ahmia clear-web search, MD5 banned-list check and txt/Markdown/HTML/.Dk report export.',
    sectionLabel: 'DFIR · Onion Search',
    group: 'dfir',
    keywords: ['darkus', 'onion', 'ahmia', 'tor', 'blacklist', 'dark web search'],
  },
  {
    path: '/threatintel/cyberview',
    label: 'CyberView — Event Map (shortcut)',
    description:
      "Shortcut into the Unified Globe's CyberView module: the verified seven-day event map, live wire and filters.",
    sectionLabel: 'Threat Intel · CyberView',
    group: 'threatintel',
    keywords: ['cyberview', 'globe', 'map', 'events', 'wire', 'outages'],
  },
  {
    path: '/threatintel/cyberview/vulnerabilities',
    label: 'CyberView — Vulnerabilities (shortcut)',
    description:
      "Shortcut into the Unified Globe's CyberView workbench: KEV queue ranked by deadline and EPSS, check/fix steps and a hunt pack.",
    sectionLabel: 'Threat Intel · CyberView',
    group: 'threatintel',
    keywords: ['cyberview', 'kev', 'patch', 'deadline', 'epss', 'hunt'],
  },
  {
    path: '/threatintel/cyberview/archive',
    label: 'CyberView — Archive (shortcut)',
    description:
      "Shortcut into the Unified Globe's CyberView archive: every checked cyber event with month, category and severity filters.",
    sectionLabel: 'Threat Intel · CyberView',
    group: 'threatintel',
    keywords: ['cyberview', 'archive', 'events', 'history'],
  },
  {
    path: '/threatintel/cyberview/trends',
    label: 'CyberView — Trends (shortcut)',
    description:
      "Shortcut into the Unified Globe's CyberView trends: events per day and changes by type, sector, country and product.",
    sectionLabel: 'Threat Intel · CyberView',
    group: 'threatintel',
    keywords: ['cyberview', 'trends', 'weekly', 'charts'],
  },
  {
    path: '/threatintel/cyberview/tabletop',
    label: 'CyberView — Tabletop Exercise (shortcut)',
    description:
      "Shortcut into the Unified Globe's CyberView tabletop: real event, invented scenario, timed injects and a facilitator clock.",
    sectionLabel: 'Threat Intel · CyberView',
    group: 'threatintel',
    keywords: ['cyberview', 'tabletop', 'exercise', 'incident response', 'injects'],
  },
  {
    path: '/dfir/geox',
    label: 'GeoX',
    description:
      'Build X (Twitter) search queries scoped to a place - geocode operator with an adjustable radius and media filters.',
    sectionLabel: 'DFIR · Identity & OSINT',
    group: 'dfir',
    keywords: ['geox', 'geolocation', 'twitter', 'x search', 'geocode', 'radius', 'social media', 'map'],
  },
  {
    path: '/threatintel/forum-actors',
    label: 'Forum Actors',
    description:
      'Search 324k accounts from a compromised MyBB forum by handle or registered address - with registration and last-seen IPs, without any credential material.',
    sectionLabel: 'Threat Intel · Dark Web',
    group: 'threatintel',
    keywords: ['forum', 'actor', 'mybb', 'handle', 'username', 'registration ip', 'pivot', 'dark web'],
  },
  {
    path: '/threatintel/domain-registrations',
    label: 'Domain Registrations',
    description: 'Newly registered domains filtered by keyword, with a daily watchlist for brands and organisations.',
    sectionLabel: 'Threat Intel · Dark Web',
    group: 'threatintel',
    keywords: [
      'domain',
      'typosquatting',
      'brand abuse',
      'new domain',
      'registration',
      'monitor',
      'watchlist',
      'phishing',
    ],
  },
  {
    path: '/threatintel/darkforums-ip',
    label: 'DarkForums IP Map',
    description:
      'IP addresses and usernames observed on a cybercrime forum, plotted by country with per-actor infrastructure grouping.',
    sectionLabel: 'Threat Intel · Dark Web',
    group: 'threatintel',
    keywords: [
      'darkforums',
      'ip map',
      'actor infrastructure',
      'forum ip',
      'geolocation',
      'country',
      'tor exit',
      'infrastructure',
    ],
  },
  {
    path: '/threatintel/cves/k8s',
    label: 'Kubernetes',
    description: 'Kubernetes-specific CVE feed.',
    sectionLabel: 'Threat Intel · CVEs',
    group: 'threatintel',
  },
  {
    path: '/threatintel/cves/exploitable',
    label: 'Exploitable',
    description: 'CVEs with known exploits.',
    sectionLabel: 'Threat Intel · CVEs',
    group: 'threatintel',
  },
  {
    path: '/threatintel/cves/list',
    label: 'CVE List',
    description: 'Full CVE listing.',
    sectionLabel: 'Threat Intel · CVEs',
    group: 'threatintel',
  },
  {
    path: '/login',
    label: 'Sign In',
    description: 'Sign in to the threat intelligence platform.',
    sectionLabel: 'Threat Intel · Account',
    group: 'threatintel',
  },
  {
    path: '/register',
    label: 'Sign Up',
    description: 'Create a threat intelligence platform account.',
    sectionLabel: 'Threat Intel · Account',
    group: 'threatintel',
  },
  {
    path: '/threatintel/profile',
    label: 'Profile',
    description: 'User profile and account settings for the threat intelligence platform.',
    sectionLabel: 'Threat Intel · Account',
    group: 'threatintel',
  },
  {
    path: '/threatintel/vera',
    label: 'Vera',
    description: 'Vera - AI-powered investigative assistant for threat intelligence workflows.',
    sectionLabel: 'Threat Intel · Tools',
    group: 'threatintel',
    keywords: ['vera', 'ai', 'assistant', 'investigation', 'chat'],
  },
];

const ADMIN_PAGES: readonly PageEntry[] = [
  {
    path: '/admin',
    label: 'Admin App',
    description: 'Internal admin - briefings, drafts, published, schedule, retention, manual entries.',
    sectionLabel: 'Admin',
    group: 'admin',
    keywords: ['admin', 'backstage', 'cms'],
  },
  {
    path: '/admin/analytics',
    label: 'Analytics Dashboard',
    description: 'Platform health, event types, countries, and recent events across the ingested CTI feed.',
    sectionLabel: 'Admin',
    group: 'admin',
    keywords: ['admin', 'analytics', 'dashboard', 'metrics'],
  },
];

export const PAGES: readonly PageEntry[] = [...PORTFOLIO_PAGES, ...DFIR_PAGES, ...THREATINTEL_PAGES, ...ADMIN_PAGES];

/** Subpage match score: higher = more relevant. -1 = no match. */
export interface ScoredPage {
  page: PageEntry;
  score: number;
}

const NORMALIZE_RE = /[^a-z0-9]+/g;

/** Tokenize + lowercase a string for matching. */
function tokenize(value: string): string[] {
  return value.toLowerCase().split(NORMALIZE_RE).filter(Boolean);
}

/**
 * Score a single page against a normalized query.
 *
 * Scoring (descending priority):
 *   - exact path match            : 100
 *   - exact label match           : 90
 *   - label contains all tokens   : 60 + per-token bonus
 *   - description contains all    : 35 + per-token bonus
 *   - sectionLabel contains all   : 25 + per-token bonus
 *   - any keyword contains all    : 45 + per-token bonus
 *   - path segment contains all   : 30
 *
 * Returns -1 if the page does not match.
 */
function scorePage(page: PageEntry, normalizedQuery: string, queryTokens: string[]): number {
  // Substring pre-check: if no query token appears in the haystack, the
  // page cannot match. This makes the worst case O(n*haystack) without
  // doing per-token AND scoring for obviously-irrelevant entries.
  const haystack = (
    page.path +
    ' ' +
    page.label +
    ' ' +
    page.description +
    ' ' +
    page.sectionLabel +
    ' ' +
    (page.keywords ?? []).join(' ')
  ).toLowerCase();

  if (normalizedQuery && !haystack.includes(normalizedQuery) && !queryTokens.some((t) => haystack.includes(t))) {
    return -1;
  }

  const label = page.label.toLowerCase();
  const desc = page.description.toLowerCase();
  const section = page.sectionLabel.toLowerCase();
  const path = page.path.toLowerCase();
  const keywords = (page.keywords ?? []).map((k) => k.toLowerCase());

  // Exact path: handle parametrized routes like /threatintel/wiki/:slug
  // by treating the path-prefix as a positive signal too.
  if (path === normalizedQuery) return 100;

  let score = 0;

  // Exact label match is the strongest signal.
  if (label === normalizedQuery) {
    score = Math.max(score, 90);
  }

  // AND-tokenised substring scoring.
  if (queryTokens.length > 0) {
    const allInLabel = queryTokens.every((t) => label.includes(t));
    const allInDesc = queryTokens.every((t) => desc.includes(t));
    const allInSection = queryTokens.every((t) => section.includes(t));
    const allInKeywords = keywords.length > 0 && queryTokens.every((t) => keywords.some((k) => k.includes(t)));
    const allInPath = queryTokens.every((t) => path.replace(/[:/]/g, ' ').includes(t));

    if (allInLabel) score = Math.max(score, 60 + queryTokens.length * 5);
    if (allInKeywords) score = Math.max(score, 45 + queryTokens.length * 4);
    if (allInDesc) score = Math.max(score, 35 + queryTokens.length * 3);
    if (allInPath) score = Math.max(score, 30);
    if (allInSection) score = Math.max(score, 25 + queryTokens.length * 2);
  }

  return score;
}

/**
 * Find pages matching the query. Substring + AND-tokenized, scored so the
 * most relevant entry surfaces first. Optional `group` filter limits the
 * search to one area (e.g. only DFIR pages).
 */
export function searchPages(query: string, options: { group?: PageGroup | 'any'; limit?: number } = {}): ScoredPage[] {
  const { group = 'any', limit = 30 } = options;
  const q = query.trim();
  if (!q) return [];
  const normalized = q.toLowerCase();
  const tokens = tokenize(q);
  if (tokens.length === 0) return [];

  const out: ScoredPage[] = [];
  for (const p of PAGES) {
    if (group !== 'any' && p.group !== group) continue;
    const s = scorePage(p, normalized, tokens);
    if (s > 0) out.push({ page: p, score: s });
  }
  out.sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score;
    // Stable tiebreak: more specific group first, then alpha.
    if (a.page.group !== b.page.group) return a.page.group.localeCompare(b.page.group);
    return a.page.label.localeCompare(b.page.label);
  });
  return out.slice(0, limit);
}

/**
 * Quick yes/no for "does this page match the query". Used by the
 * UnifedSearch omnibox to decide whether a "Pages" section should render.
 */
export function hasPageMatch(query: string, group?: PageGroup): boolean {
  return searchPages(query, { group, limit: 1 }).length > 0;
}
