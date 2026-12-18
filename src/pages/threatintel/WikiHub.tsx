import { lazy, type JSX } from 'react';
import { Brain } from 'lucide-react';
import { CategoryHub, type CategoryHubTab } from '../../components/threatintel/CategoryHub';

const tabs: CategoryHubTab[] = [
  {
    id: 'wiki',
    label: 'Threat Intel Wiki',
    desc: 'Long-form articles on Telegram OSINT and dark-web monitoring.',
    Component: lazy(() => import('../dfir/Wiki')),
  },
  {
    id: 'mitre',
    label: 'MITRE ATT&CK',
    desc: 'MITRE ATT&CK matrix with technique pivots.',
    Component: lazy(() => import('../dfir/MitreMatrix')),
  },
  {
    id: 'f3ead',
    label: 'F3EAD',
    desc: 'F3EAD intelligence workflow framework.',
    Component: lazy(() => import('./F3ead')),
  },
  {
    id: 'threat-led-defence',
    label: 'Threat Led Defence',
    desc: 'BS5055 cyber resilience standard: understand threats, design controls, validate controls.',
    Component: lazy(() => import('./ThreatLedDefence')),
  },
  {
    id: 'f2t2ea',
    label: 'F2T2EA',
    desc: 'F2T2EA joint targeting cycle.',
    Component: lazy(() => import('./F2t2ea')),
  },
  {
    id: 'ooda',
    label: 'OODA Loop',
    desc: 'OODA decision cycle - observe, orient, decide, act.',
    Component: lazy(() => import('./Ooda')),
  },
  {
    id: 'kill-chain-v2',
    label: 'Kill Chain v2',
    desc: 'Cyber Kill Chain v2 - 7 phases plus lateral movement and a campaign overlay.',
    Component: lazy(() => import('./KillChainV2')),
  },
  {
    id: 'unified-kill-chain',
    label: 'Unified Kill Chain',
    desc: 'Unified Kill Chain - 18 phases across In, Through and Out cycles.',
    Component: lazy(() => import('./UnifiedKillChain')),
  },
  {
    id: 'insider',
    label: 'Insider Threat Matrix',
    desc: 'Insider threat matrix and detection guidance.',
    Component: lazy(() => import('./InsiderThreatMatrix')),
  },
  {
    id: 'owasp',
    label: 'OWASP AI Landscape',
    desc: 'OWASP AI security landscape and LLM top-10.',
    Component: lazy(() => import('./OwaspAiLandscape')),
  },
  {
    id: 'llm',
    label: 'LLM Threat Atlas',
    desc: 'MITRE ATLAS - LLM and AI threat atlas.',
    Component: lazy(() => import('./LlmThreatAtlas')),
  },
  {
    id: 'about',
    label: 'About',
    desc: 'What is covered, data principles and the analyst-first design intent.',
    Component: lazy(() => import('./About')),
  },
];

export default function WikiHub(): JSX.Element {
  return (
    <CategoryHub
      title="Knowledge Hub"
      description="One surface for knowledge and frameworks: the intel wiki, MITRE ATT&CK, F3EAD, F2T2EA, OODA, kill chains, insider threat and AI frameworks."
      icon={<Brain size={28} />}
      tabs={tabs}
    />
  );
}
