import { lazy, type JSX } from 'react';
import { ExternalLink } from 'lucide-react';
import { CategoryHub, type CategoryHubTab } from '../../components/threatintel/CategoryHub';

const tabs: CategoryHubTab[] = [
  {
    id: 'external',
    label: 'External Resources',
    desc: 'Off-site cross-references - dashboards, OSINT directories, training labs.',
    Component: lazy(() => import('./ExternalResources')),
  },
  {
    id: 'awesome',
    label: 'Awesome Lists',
    desc: 'Curated awesome-security list - vetted, ranked, kept current.',
    Component: lazy(() => import('../dfir/AwesomeLists')),
  },
  {
    id: 'cerast',
    label: 'Cerast Intelligence',
    desc: 'OSINT domain exposure search - exposed paths, staging, misconfigs.',
    Component: lazy(() => import('./Cerast')),
  },
  {
    id: 'threatmon',
    label: 'ThreatMon Infostealer',
    desc: 'Infostealer log search - compromised credentials by domain.',
    Component: lazy(() => import('./ThreatMonInfostealer')),
  },
];

export default function ExternalHub(): JSX.Element {
  return (
    <CategoryHub
      title="External Resources Hub"
      description="One surface for external references: curated directories, awesome lists and third-party exposure lookups."
      icon={<ExternalLink size={28} />}
      tabs={tabs}
    />
  );
}
