import { lazy, type JSX } from 'react';
import { Shield } from 'lucide-react';
import { CategoryHub, type CategoryHubTab } from '../../components/threatintel/CategoryHub';

const tabs: CategoryHubTab[] = [
  {
    id: 'detection-wiki',
    label: 'Detection Wiki',
    desc: 'Mirrored detection.wiki - Sigma, Elastic, Splunk, Kusto, YARA-L, Panther and Sublime rules.',
    Component: lazy(() => import('./DetectionWiki')),
  },
  {
    id: 'detections',
    label: 'Detection Rules',
    desc: 'Detection rule catalog - Sigma, YARA, Suricata, KQL.',
    Component: lazy(() => import('./Detections')),
  },
  {
    id: 'disarm',
    label: 'DISARM Framework',
    desc: 'DISARM red-team framework mapping.',
    Component: lazy(() => import('./DisarmFramework')),
  },
  {
    id: 'yara',
    label: 'YARA Hub',
    desc: 'YARA rule hub - community and curated rules.',
    Component: lazy(() => import('./Yarahub')),
  },
  {
    id: 'signal',
    label: 'Threat Signal RSS',
    desc: 'Threat-signal RSS feed with auto-classified indicators.',
    Component: lazy(() => import('./ThreatSignalRss')),
  },
  {
    id: 'rulehound',
    label: 'Rulehound Catalog',
    desc: 'MITRE ATT&CK detection rules from Sigma, Splunk, Elastic, Sublime, Panther and Anvilogic.',
    Component: lazy(() => import('./RulehoundCatalog')),
  },
  {
    id: 'atomic-red-team',
    label: 'Atomic Red Team',
    desc: 'Atomic Red Team ATT&CK test catalog with platform and executor metadata.',
    Component: lazy(() => import('./AtomicRedTeam')),
  },
  {
    id: 'coverage',
    label: 'Detection Coverage',
    desc: 'Joins CISA KEV and EPSS against published detection rules to show coverage gaps.',
    Component: lazy(() => import('./DetectionCoverage')),
  },
  {
    id: 'security-context',
    label: 'SecurityContext',
    desc: 'Enrichment for repositories, packages, products, CVEs and software stacks.',
    Component: lazy(() => import('./SecurityContext')),
  },
];

export default function DetectionHub(): JSX.Element {
  return (
    <CategoryHub
      title="Detection Hub"
      description="One surface for detection engineering: rule catalogs, ATT&CK mappings, YARA, DISARM, threat-signal feeds, coverage gaps and emulation tests."
      icon={<Shield size={28} />}
      tabs={tabs}
    />
  );
}
