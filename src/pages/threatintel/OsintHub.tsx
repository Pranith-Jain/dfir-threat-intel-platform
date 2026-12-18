import { lazy, type JSX } from 'react';
import { Search } from 'lucide-react';
import { CategoryHub, type CategoryHubTab } from '../../components/threatintel/CategoryHub';

const tabs: CategoryHubTab[] = [
  {
    id: 'framework',
    label: 'OSINT Framework',
    desc: 'OSINT framework browser - 70+ tools organized by category.',
    Component: lazy(() => import('../dfir/OsintFramework')),
  },
  {
    id: 'cli',
    label: 'OSINT CLI Tools',
    desc: 'Curated CLI tools - username, email, domain, social, recon.',
    Component: lazy(() => import('./OsintCliTools')),
  },
  {
    id: 'map',
    label: 'Country Map',
    desc: 'Country-based OSINT map - sources by jurisdiction.',
    Component: lazy(() => import('./OsintCountryMap')),
  },
  {
    id: 'toolbox',
    label: 'Curated Toolbox',
    desc: 'Curated security toolbox - hand-picked, vetted, well-maintained.',
    Component: lazy(() => import('./CuratedToolbox')),
  },
  {
    id: 'certs',
    label: 'Free Cert Courses',
    desc: 'Free certification tracks - security, cloud, blue team, OSINT, GRC.',
    Component: lazy(() => import('./CuratedCerts')),
  },
  {
    id: 'secops',
    label: 'SecOps Tools',
    desc: 'SecOps tools catalog - SIEM, EDR, SOAR, log shippers.',
    Component: lazy(() => import('../dfir/SecopsCatalog')),
  },
  {
    id: 'directory',
    label: 'Portal Directory',
    desc: 'Curated directory of 40 OSINT portals and resources filtered by category.',
    Component: lazy(() => import('./OsintDirectory')),
  },
  {
    id: 'github-repos',
    label: 'OSINT Toolbox',
    desc: 'All 35 repos from The-Osint-Toolbox - 2,000+ tool links across categories.',
    Component: lazy(() => import('./OsintGithubRepos')),
  },
  {
    id: 'cheyenne',
    label: 'Cheyenne EO Board',
    desc: 'Working satellite earth-observation board with SGP4 positions and pass prediction.',
    Component: lazy(() => import('./Cheyenne')),
  },
  {
    id: 'ax-tools',
    label: 'AX Tool Directory',
    desc: '200+ OSINT and security tools across 24 categories with free/paid filters.',
    Component: lazy(() => import('./AxiTools')),
  },
  {
    id: 'cti-bookmarks',
    label: 'CTI Bookmarks',
    desc: '387 curated CTI links across intel levels, tagged by platform integration status.',
    Component: lazy(() => import('./CtiBookmarks')),
  },
];

export default function OsintHub(): JSX.Element {
  return (
    <CategoryHub
      title="OSINT Hub"
      description="One surface for OSINT: frameworks, CLI tools, country maps, curated toolboxes, directories, satellite earth-observation tracking and CTI bookmarks."
      icon={<Search size={28} />}
      tabs={tabs}
    />
  );
}
