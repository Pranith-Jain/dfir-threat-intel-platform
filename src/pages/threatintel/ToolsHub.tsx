import { lazy, type JSX } from 'react';
import { Wrench } from 'lucide-react';
import { CategoryHub, type CategoryHubTab } from '../../components/threatintel/CategoryHub';

const tabs: CategoryHubTab[] = [
  {
    id: 'copilot',
    label: 'Threat Intel Copilot',
    desc: 'AI copilot - ask, pivot, summarize, draft.',
    Component: lazy(() => import('./Copilot')),
  },
  {
    id: 'vera',
    label: 'Vera',
    desc: 'AI-powered investigative assistant for threat intelligence workflows.',
    Component: lazy(() => import('./VeraChat')),
  },
  {
    id: 'entity-graph',
    label: 'Entity Graph',
    desc: 'Interactive topology of CVEs, actors, IOCs, sectors and techniques.',
    Component: lazy(() => import('./EntityGraphPage')),
  },
  {
    id: 'mcp-search',
    label: 'MCP Search',
    desc: 'Search reports, CVEs, IOCs, briefings, STIX bundles and knowledge graph via MCP tools.',
    Component: lazy(() => import('./McpSearch')),
  },
  {
    id: 'stix-hub',
    label: 'STIX Hub',
    desc: 'STIX 2.1 bundle browsing, IP enrichment and API access.',
    Component: lazy(() => import('./StixHub')),
  },
  {
    id: 'tg-intel-search',
    label: 'TG Intel Search',
    desc: 'Boolean search across Telegram messages with IOC extraction.',
    Component: lazy(() => import('./TgIntelSearch')),
  },
  {
    id: 'socradar-tools',
    label: 'Tactical Radar Tools',
    desc: 'DDoS intelligence, FortiGate breach check, healthcare breach tracking.',
    Component: lazy(() => import('./SocradarTools')),
  },
  {
    id: 'unified-search',
    label: 'Unified Search',
    desc: 'Cross-source search across the entire platform.',
    Component: lazy(() => import('./UnifiedSearch')),
  },
  {
    id: 'directory',
    label: 'Tools Directory',
    desc: 'Curated catalog of 53 security tools organized by category.',
    Component: lazy(() => import('./ToolsDirectory')),
  },
  {
    id: 'darknet-intel',
    label: 'Darknet Intel',
    desc: '43 tools across 13 providers - IP reputation, malware, vulnerability, ransomware and breach intelligence.',
    Component: lazy(() => import('../DarknetIntel')),
  },
];

export default function ToolsHub(): JSX.Element {
  return (
    <CategoryHub
      title="Tools Hub"
      description="One surface for the platform's analyst tools: copilots, entity graph, MCP search, STIX hub, Telegram search, unified search and tool directories."
      icon={<Wrench size={28} />}
      tabs={tabs}
    />
  );
}
