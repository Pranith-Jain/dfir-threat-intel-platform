/**
 * AI Security Hub — one tabbed surface over the platform's AI-risk pages.
 *
 * The Overview tab keeps the original card landing (live counts from
 * /api/v1/ai-security/). Every other tab lazy-embeds the page that also
 * lives at its own URL, so nothing is removed: the hub just gives one
 * place to move between incidents, rogue agents, offensive tooling,
 * prompt hunting, live vulns and frameworks.
 */
import { Suspense, lazy, useEffect, useState, type ComponentType, type JSX } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { Shield, Bot, Newspaper, Wrench, ScanLine, Bug, AlertTriangle, Rss, LayoutGrid } from 'lucide-react';
import { DataPageLayout } from '../../components/DataPageLayout';
import { TabLoader } from '../../components/ui/TabLoader';
import { errMessage } from '../../lib/log';
import { AiSummaryCard } from '../../components/intel/AiSummaryCard';
import { PostAnalysisButton } from '../../components/threatintel/PostAnalysisButton';
import { HubTabBar } from '../../components/threatintel/HubTabBar';

interface HubIndex {
  hub: string;
  builtAt: string;
  counts: {
    matrixTools: number;
    matrixCategories: number;
    incidentReports: number;
    escapeDrift: boolean | null;
    vulns?: number;
    vulnKev?: number;
    advisories?: number;
    research?: number;
  };
  matrixByCategory: Record<string, number>;
  latestIncidentAt: string | null;
  latestMatrixCheck: string | null;
  latestAdvisoryAt?: string | null;
  latestResearchAt?: string | null;
}

interface Parity {
  drift: boolean;
  onlyUpstream: string[];
  onlyLocal: string[];
  local: { entries: number };
  upstream: { embeddedIds: number };
}

const CARDS = [
  {
    to: '/threatintel/ai-escape',
    icon: Bot,
    title: 'AI Escape / Rogue Agents',
    desc: 'Containment-failure registry — indexed by the failed control, with CBS scores and guardrail analysis.',
    key: 'escape',
  },
  {
    to: '/threatintel/ai-incidents',
    icon: Newspaper,
    title: 'AI Incidents',
    desc: 'Daily mirror of incidentdatabase.ai reports — harms in the wild, linked back to the cite.',
    key: 'incidents',
  },
  {
    to: '/threatintel/ai-security-matrix',
    icon: Wrench,
    title: 'AI Security Matrix Tools',
    desc: 'Daily mirror of aisecuritymatrix.com — AI-enabled pentest / scanner / MCP / skill tooling.',
    key: 'matrix',
  },
  {
    to: '/dfir/nhi-scan',
    icon: ScanLine,
    title: 'NHI Scanner',
    desc: 'Non-human & agent identity risk — deterministic Tier 1–4 vs OWASP NHI Top 10, fully local.',
    key: 'nhi',
  },
  {
    to: '/threatintel/wiki/llm',
    icon: Bug,
    title: 'AI Vulns — LLM Threat Atlas',
    desc: '480 curated LLM/agentic attack vectors with OWASP + MITRE ATLAS crosswalk.',
    key: 'atlas',
  },
  {
    to: '/threatintel/ai-vulns',
    icon: Bug,
    title: 'AI Vulns — Live Tracking',
    desc: 'Realtime CVE tracking — EUVD + NVD + OSV watchlist, KEV overlap, EPSS exploit-probability.',
    key: 'vulns',
  },
  {
    to: '/threatintel/ai-advisories',
    icon: Rss,
    title: 'Advisories & Research',
    desc: 'CVE firehose, tool release trains, ExploitDB PoCs, plus Hacktron/Unit42/CSA research.',
    key: 'advisories',
  },
  {
    to: '/threatintel/glasswing',
    icon: Bot,
    title: 'Project Glasswing Ledger',
    desc: "CVEs Anthropic's AI programme disclosed, with the project and weakness class the CVE record drops.",
    key: 'glasswing',
  },
];

const TAB_IDS = [
  'overview',
  'ai-incidents',
  'ai-escape',
  'ai-matrix',
  'ai-vulns',
  'ai-advisories',
  'artex',
  'ai-cti-feed',
  'ai-llm-intel',
  'ai-honeypot',
  'llm-atlas',
  'owasp',
  'glasswing',
  'cairn',
  'orca',
  'agentic-attacks',
  'promptintel',
  'nova',
  'hacking-incidents',
  'offsec-harnesses',
  'ai-playbook',
  'denali',
  'vulnology',
  'research-projects',
] as const;

type TabId = (typeof TAB_IDS)[number];

interface AiTab {
  id: TabId;
  label: string;
  desc: string;
  Component?: ComponentType;
}

const TABS: AiTab[] = [
  { id: 'overview', label: 'OVERVIEW', desc: 'Live counts and entry points into every AI security surface' },
  {
    id: 'ai-incidents',
    label: 'AI INCIDENTS',
    desc: 'Daily mirror of incidentdatabase.ai reports — AI harms in the wild',
    Component: lazy(() => import('./AiIncidents')),
  },
  {
    id: 'ai-escape',
    label: 'ESCAPE',
    desc: 'AI agent containment failures indexed by the failed control',
    Component: lazy(() => import('./AiEscape')),
  },
  {
    id: 'ai-matrix',
    label: 'MATRIX',
    desc: 'AI-enabled pentest, scanner, MCP and skill tooling from aisecuritymatrix.com',
    Component: lazy(() => import('./AiSecurityMatrix')),
  },
  {
    id: 'ai-vulns',
    label: 'AI VULNS',
    desc: 'EUVD + NVD + OSV watchlist with KEV overlap and EPSS scoring',
    Component: lazy(() => import('./AiVulns')),
  },
  {
    id: 'ai-advisories',
    label: 'ADVISORIES',
    desc: 'CVE firehose, tool releases, ExploitDB PoCs and AI security research',
    Component: lazy(() => import('./AiAdvisories')),
  },
  {
    id: 'artex',
    label: 'ARTEX',
    desc: 'AI-nexus attack and tool events with defanged IoCs and exposure hits',
    Component: lazy(() => import('./ArtexTracker')),
  },
  {
    id: 'ai-cti-feed',
    label: 'GENAI CTI',
    desc: 'OWASP GenAI Threat Intelligence Initiative — AI threat actors and techniques from STIX 2.1',
    Component: lazy(() => import('./AiCtiFeed')),
  },
  {
    id: 'ai-llm-intel',
    label: 'LLM INTEL',
    desc: 'Campaigns, ATT&CK techniques, trends and write-ups on LLM-specific abuse',
    Component: lazy(() => import('./AiLlmIntel')),
  },
  {
    id: 'ai-honeypot',
    label: 'HONEYPOT',
    desc: 'LLM/AI endpoint honeypot telemetry — attacker categories, top IPs, attack volume',
    Component: lazy(() => import('./AiHoneypotObservatory')),
  },
  {
    id: 'llm-atlas',
    label: 'LLM ATLAS',
    desc: 'MITRE ATLAS — curated LLM and agentic attack vectors with framework crosswalk',
    Component: lazy(() => import('./LlmThreatAtlas')),
  },
  {
    id: 'owasp',
    label: 'OWASP AI',
    desc: 'OWASP AI security landscape and LLM top-10',
    Component: lazy(() => import('./OwaspAiLandscape')),
  },
  {
    id: 'glasswing',
    label: 'GLASSWING',
    desc: 'CVEs disclosed through Anthropic AI vulnerability-discovery programme',
    Component: lazy(() => import('./Glasswing')),
  },
  {
    id: 'cairn',
    label: 'CAIRN',
    desc: 'Cisco-Talos cognitive artifact intel — tiered YARA rules and families, with an edge scanner',
    Component: lazy(() => import('./Cairn')),
  },
  {
    id: 'orca',
    label: 'ORCA',
    desc: 'AI agent security incident archive — 417 records with real-harm and involvement triage',
    Component: lazy(() => import('./OrcaIncidents')),
  },
  {
    id: 'agentic-attacks',
    label: 'AGENTIC ATTACKS',
    desc: 'AI-agent attack frameworks, sourced indicators and a scored ATT&CK layer',
    Component: lazy(() => import('./AgenticAttacks')),
  },
  {
    id: 'promptintel',
    label: 'PROMPTINTEL',
    desc: 'IoPC taxonomy — prompt/agent attack techniques mapped to OWASP, ATLAS, SAIF, AARM and NIST',
    Component: lazy(() => import('./PromptIntel').then((m) => ({ default: m.PromptIntel }))),
  },
  {
    id: 'nova',
    label: 'NOVA',
    desc: 'Prompt pattern matching — jailbreak, injection and exfiltration rules with an edge scanner',
    Component: lazy(() => import('./Nova')),
  },
  {
    id: 'hacking-incidents',
    label: 'AI HACKING',
    desc: 'hackingincidents.ai — cyberattacks where AI use is stated or suspected',
    Component: lazy(() => import('./HackingIncidents')),
  },
  {
    id: 'offsec-harnesses',
    label: 'OFFSEC HARNESSES',
    desc: 'offsecharnesses.ai — offensive-AI harnesses, tiers, actors and sources',
    Component: lazy(() => import('./OffsecHarnesses')),
  },
  {
    id: 'ai-playbook',
    label: 'PLAYBOOK',
    desc: 'AI security taxonomy — system divisions, risk identifiers and cited CVEs joined to KEV',
    Component: lazy(() => import('./AiSecurityPlaybook')),
  },
  {
    id: 'denali',
    label: 'DENALI',
    desc: 'Deterministic AI security rules, asset taxonomy, ADRs and runtime checks',
    Component: lazy(() => import('./Denali')),
  },
  {
    id: 'vulnology',
    label: 'VULNOLOGY',
    desc: 'Lean 4 machine-checked CWE formalisation, proofs and counterexample boundaries',
    Component: lazy(() => import('./Vulnology')),
  },
  {
    id: 'research-projects',
    label: 'RESEARCH',
    desc: 'Grid-STIX and ARTEX-CC research projects — metadata and upstream links',
    Component: lazy(() => import('./ResearchProjects')),
  },
];

function OverviewTab(): JSX.Element {
  const [hub, setHub] = useState<HubIndex | null>(null);
  const [parity, setParity] = useState<Parity | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async (): Promise<void> => {
    setLoading(true);
    setError(null);
    try {
      const [hRes, pRes] = await Promise.all([
        fetch('/api/v1/ai-security/'),
        fetch('/api/v1/ai-security/escape-parity'),
      ]);
      if (!hRes.ok) throw new Error(`hub HTTP ${hRes.status}`);
      setHub((await hRes.json()) as HubIndex);
      if (pRes.ok) setParity((await pRes.json()) as Parity);
    } catch (e) {
      setError(errMessage(e));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const countFor = (key: string): string => {
    if (!hub) return '—';
    if (key === 'matrix') return String(hub.counts.matrixTools);
    if (key === 'incidents') return String(hub.counts.incidentReports);
    if (key === 'escape') return String(parity?.local.entries ?? '—');
    if (key === 'vulns') return String(hub.counts.vulns ?? '—');
    if (key === 'advisories') return String((hub.counts.advisories ?? 0) + (hub.counts.research ?? 0));
    return '';
  };

  return (
    <>
      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 mb-4 flex items-center justify-between gap-3">
          <span className="text-xs text-body">{error}</span>
          <button type="button" onClick={() => void load()} className="text-xs font-mono underline">
            Retry
          </button>
        </div>
      )}
      {loading && !hub && <TabLoader />}
      {hub?.counts.escapeDrift && parity && (
        <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 mb-4 flex gap-3">
          <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
          <div className="text-xs leading-relaxed text-body">
            <span className="font-bold">Escape Watch drift:</span> ai-escape.watch lists {parity.upstream.embeddedIds}{' '}
            embedded IDs vs local {parity.local.entries}. Only upstream:{' '}
            <span className="font-mono">{parity.onlyUpstream.join(', ') || '—'}</span>
            {parity.onlyLocal.length > 0 && (
              <>
                {' '}
                · only local: <span className="font-mono">{parity.onlyLocal.join(', ')}</span>
              </>
            )}
            . Port via reviewed PR — the seed never auto-overwrites.
          </div>
        </div>
      )}
      {!error && (hub || !loading) && (
        <>
          <div className="surface-card p-4 mb-4 flex flex-wrap gap-x-8 gap-y-3">
            {[
              { label: 'Matrix tools', value: hub?.counts.matrixTools ?? '—' },
              { label: 'Incident reports', value: hub?.counts.incidentReports ?? '—' },
              { label: 'AI vulns', value: hub?.counts.vulns ?? '—' },
              { label: 'KEV-listed', value: hub?.counts.vulnKev ?? '—' },
              { label: 'Advisories', value: hub?.counts.advisories ?? '—' },
              { label: 'Research', value: hub?.counts.research ?? '—' },
              {
                label: 'Latest incident',
                value: hub?.latestIncidentAt ? new Date(hub.latestIncidentAt).toLocaleDateString() : '—',
              },
              {
                label: 'Matrix checked',
                value: hub?.latestMatrixCheck ? new Date(hub.latestMatrixCheck).toLocaleDateString() : '—',
              },
            ].map(({ label, value }) => (
              <div key={label}>
                <div className="text-micro font-mono uppercase tracking-wider text-muted">{label}</div>
                <div className="text-xl font-bold text-heading">{value}</div>
              </div>
            ))}
          </div>
          {CARDS.length > 0 && (
            <div className="mb-4">
              <AiSummaryCard
                surface="AI Security Hub"
                dayKey={hub?.builtAt?.slice(0, 10)}
                requireAdmin={false}
                autoFetch={false}
                items={CARDS.slice(0, 20).map((c) => ({
                  title: c.title,
                  body: c.desc ?? '',
                  source: 'AI Security Hub',
                }))}
              />
            </div>
          )}
          <div className="grid gap-2 sm:grid-cols-2">
            {CARDS.map(({ to, icon: Icon, title, desc, key }) => (
              <div
                key={key}
                className="rounded-xl border border-line-1 bg-surface-100/50 p-4 hover:border-rose-500/50 transition-colors group"
              >
                <Link to={to} className="block">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="flex items-center gap-2 text-sm font-bold text-heading group-hover:text-rose-600 dark:group-hover:text-rose-400">
                      <Icon className="w-4 h-4 text-muted" /> {title}
                    </h3>
                    {countFor(key) && <span className="text-sm font-mono font-bold text-heading">{countFor(key)}</span>}
                  </div>
                  <p className="text-xs text-muted mt-1 leading-relaxed">{desc}</p>
                </Link>
                <div className="mt-2 flex justify-end">
                  <PostAnalysisButton compact title={title} description={desc ?? ''} source="AI Security Hub" />
                </div>
              </div>
            ))}
          </div>
          <p className="mt-4 text-micro font-mono text-muted text-center">
            matrix: aisecuritymatrix.com/data.json · incidents: incidentdatabase.ai/rss.xml · vulns: EUVD+NVD+OSV+EPSS ·
            advisories: cvelistV5+atoms+exploitdb · research: hacktron/unit42/csa/bleeping · escape: ai-escape.watch
            parity-only · built {hub?.builtAt ? new Date(hub.builtAt).toLocaleString() : '—'}
          </p>
        </>
      )}
    </>
  );
}

export default function AiSecurityHub(): JSX.Element {
  const [params, setParams] = useSearchParams();
  const requested = params.get('view');
  const active: TabId =
    requested && (TAB_IDS as readonly string[]).includes(requested) ? (requested as TabId) : 'overview';
  const current = TABS.find((t) => t.id === active) ?? TABS[0]!;

  const select = (raw: string): void => {
    const id: TabId = (TAB_IDS as readonly string[]).includes(raw) ? (raw as TabId) : 'overview';
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        next.delete('tab');
        if (id === 'overview') next.delete('view');
        else next.set('view', id);
        return next;
      },
      { replace: true }
    );
  };

  const Active = current.Component;

  return (
    <DataPageLayout
      backTo="/threatintel"
      backLabel="Threat Intel"
      icon={<Shield size={28} />}
      title="AI Security Hub"
      description="One tracking surface for AI risk: rogue-agent containment failures, real-world AI incidents, offensive tooling, non-human identities, prompt hunting, live vuln tracking, frameworks and advisories."
      maxWidthClass="max-w-7xl"
      headerExtra={
        <PostAnalysisButton
          title="AI Security Hub"
          description="AI risk: rogue agents, incidents, offensive tooling, prompt hunting, live vulns, frameworks and advisories."
          source="AI Security Hub"
          compact
        />
      }
    >
      <section className="mb-5 overflow-hidden rounded-xl border border-line-1 bg-surface-100/40">
        <div className="flex items-center justify-between gap-3 border-b border-line-1 px-4 py-2">
          <span className="inline-flex items-center gap-1.5 font-mono text-micro font-semibold uppercase tracking-wider text-muted">
            <LayoutGrid size={12} aria-hidden /> {TABS.length} sections
          </span>
          <span className="hidden font-mono text-micro text-muted sm:inline">Use ← → to move between sections</span>
        </div>
        <HubTabBar tabs={TABS} active={active} onChange={select} label="AI Security Hub" />
      </section>

      <div className="mb-5 flex items-start gap-3 rounded-xl border border-rose-500/20 bg-rose-500/[0.04] px-4 py-3">
        <span className="mt-0.5 shrink-0 rounded bg-rose-500/10 px-1.5 py-0.5 font-mono text-micro font-bold uppercase tracking-wider text-rose-700 dark:text-rose-300">
          {current.label}
        </span>
        <p className="text-xs leading-relaxed text-body">{current.desc}</p>
      </div>

      <div role="tabpanel">
        <Suspense fallback={<TabLoader />}>
          {active === 'overview' ? <OverviewTab /> : Active ? <Active /> : null}
        </Suspense>
      </div>
    </DataPageLayout>
  );
}
