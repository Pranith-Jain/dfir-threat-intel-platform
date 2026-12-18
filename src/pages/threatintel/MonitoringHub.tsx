import { lazy, type JSX } from 'react';
import { Bell } from 'lucide-react';
import { CategoryHub, type CategoryHubTab } from '../../components/threatintel/CategoryHub';

const tabs: CategoryHubTab[] = [
  {
    id: 'threat-actor-monitor',
    label: 'Threat Actor Monitor',
    desc: 'Real-time APT monitoring across groups, techniques and OSINT feeds with ATT&CK and kill-chain mapping.',
    Component: lazy(() => import('./ThreatActorMonitor')),
  },
  {
    id: 'alerts',
    label: 'Alert Feed',
    desc: 'Prioritised threat intelligence alerts - noise-filtered, confidence-scored, matched to your estate.',
    Component: lazy(() => import('./AlertFeed')),
  },
  {
    id: 'ransomware-live',
    label: 'Ransomware Live',
    desc: 'Live ransomware victim and group monitoring with sector/region filtering.',
    Component: lazy(() => import('./RansomwareLive')),
  },
];

export default function MonitoringHub(): JSX.Element {
  return (
    <CategoryHub
      title="Monitoring Hub"
      description="One surface for continuous monitoring: actor activity, prioritised alerts and live ransomware activity."
      icon={<Bell size={28} />}
      tabs={tabs}
    />
  );
}
