import { lazy, type JSX } from 'react';
import { FileText } from 'lucide-react';
import { CategoryHub, type CategoryHubTab } from '../../components/threatintel/CategoryHub';

const tabs: CategoryHubTab[] = [
  {
    id: 'reports',
    label: 'Threat Intel Reports',
    desc: 'Original research reports with IOCs, detections and severity scoring.',
    Component: lazy(() => import('./ThreatIntelReports')),
  },
  {
    id: 'ai',
    label: 'AI Reports',
    desc: 'AI-generated research reports from LLM analysis.',
    Component: lazy(() => import('./AIReportShowcase')),
  },
  {
    id: 'writeups',
    label: 'Write-ups',
    desc: 'Security write-ups and post-mortems.',
    Component: lazy(() => import('./Writeups')),
  },
  {
    id: 'signal',
    label: 'Research Signal',
    desc: 'Research-signal feed - what changed since last visit.',
    Component: lazy(() => import('./Signal')),
  },
  {
    id: 'redhunt',
    label: 'RedHunt Insights',
    desc: 'RedHunt Labs threat-intel insights.',
    Component: lazy(() => import('./RedHuntInsights')),
  },
  {
    id: 'volexity',
    label: 'Volexity',
    desc: 'Volexity threat-intelligence posts.',
    Component: lazy(() => import('./VolexityThreatIntel')),
  },
  {
    id: 'redhunt-labs',
    label: 'RedHunt Labs Research',
    desc: 'RedHunt Labs research publications - vulnerability disclosures, threat reports, tool releases.',
    Component: lazy(() => import('./RedHuntLabsResearch')),
  },
  {
    id: 'attack-flow',
    label: 'Attack Flow Library',
    desc: 'ATT&CK attack-flow library with reusable patterns.',
    Component: lazy(() => import('./AttackFlowLibrary')),
  },
  {
    id: 'flowviz',
    label: 'FlowViz',
    desc: 'AI attack-flow visualizer: report URL or text to ATT&CK graph with exports.',
    Component: lazy(() => import('./FlowViz')),
  },
  {
    id: 'ti-mindmap',
    label: 'TI Mindmap',
    desc: 'LLM threat-report mindmaps: dossier, Mermaid mindmap, TTP timeline, Navigator layer.',
    Component: lazy(() => import('./TiMindmap')),
  },
  {
    id: 'knowledge',
    label: 'Knowledge Graph',
    desc: 'Knowledge graph of actors, malware, campaigns and IOCs.',
    Component: lazy(() => import('./KnowledgeGraph')),
  },
  {
    id: 'ach',
    label: 'ACH',
    desc: 'Analysis of Competing Hypotheses.',
    Component: lazy(() => import('./ACH')),
  },
  {
    id: 'agentic',
    label: 'Agentic Research',
    desc: 'AI agent-driven research generation - automated threat intelligence briefs and analysis.',
    Component: lazy(() => import('./AgenticReports')),
  },
];

export default function ResearchHub(): JSX.Element {
  return (
    <CategoryHub
      title="Research Hub"
      description="One surface for research: reports, write-ups, vendor research feeds, attack-flow tooling, knowledge graph, ACH and agentic research generation."
      icon={<FileText size={28} />}
      tabs={tabs}
    />
  );
}
