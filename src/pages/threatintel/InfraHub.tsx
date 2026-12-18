import { lazy, type JSX } from 'react';
import { Cloud } from 'lucide-react';
import { CategoryHub, type CategoryHubTab } from '../../components/threatintel/CategoryHub';

const tabs: CategoryHubTab[] = [
  {
    id: 'cloud',
    label: 'Cloud Threat Landscape',
    desc: 'Cloud threat landscape - AWS, Azure, GCP, Kubernetes, SaaS.',
    Component: lazy(() => import('./CloudThreatLandscape')),
  },
  {
    id: 'infra',
    label: 'Infrastructure Intel',
    desc: 'Infrastructure intelligence - ASN, IP, certificate, hosting pivots.',
    Component: lazy(() => import('./InfraIntel')),
  },
  {
    id: 'webamon',
    label: 'Webamon',
    desc: 'Web asset monitoring - external footprint, exposed services, drift detection.',
    Component: lazy(() => import('./Webamon')),
  },
  {
    id: 'webamon-dtb',
    label: 'Webamon DTB',
    desc: 'Daily campaign intelligence - phishing/malware estate tracking and takedowns.',
    Component: lazy(() => import('../WebamonDtb')),
  },
  {
    id: 'pcmedicalist',
    label: 'PCMedicalist',
    desc: 'Daily security-intel digest with an 11-layer taxonomy and CVE tracking.',
    Component: lazy(() => import('./PcMedicalist')),
  },
  {
    id: 'domain',
    label: 'Domain Monitor',
    desc: 'Domain monitoring - typosquats, lookalikes, certificate transparency.',
    Component: lazy(() => import('./DomainMonitor')),
  },
  {
    id: 'ai-honeypot',
    label: 'AI Honeypot',
    desc: 'LLM/AI endpoint honeypot intelligence - attacker categories, top IPs, attack volume.',
    Component: lazy(() => import('./AiHoneypotObservatory')),
  },
  {
    id: 'ai-llm-intel',
    label: 'AI/LLM Threat Intel',
    desc: 'Campaigns, ATT&CK techniques, trends and write-ups on LLM-specific abuse.',
    Component: lazy(() => import('./AiLlmIntel')),
  },
];

export default function InfraHub(): JSX.Element {
  return (
    <CategoryHub
      title="Infrastructure Hub"
      description="One surface for infrastructure and cloud intelligence: cloud threat landscape, ASN/IP/cert pivots, web asset monitoring, domain monitoring and AI endpoint telemetry."
      icon={<Cloud size={28} />}
      tabs={tabs}
    />
  );
}
