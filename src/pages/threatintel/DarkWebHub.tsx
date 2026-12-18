import { lazy, type JSX } from 'react';
import { Globe } from 'lucide-react';
import { CategoryHub, type CategoryHubTab } from '../../components/threatintel/CategoryHub';

const tabs: CategoryHubTab[] = [
  {
    id: 'watch',
    label: 'Dark Web Watch',
    desc: 'Dark-web monitoring dashboard.',
    Component: lazy(() => import('./DarkWebOsintTools')),
  },
  {
    id: 'markets',
    label: 'Markets Timeline',
    desc: 'Darknet market timelines - Empire, Genesis, Hydra successors.',
    Component: lazy(() => import('./DarknetMarketsTimeline')),
  },
  {
    id: 'darknetlist',
    label: 'Darknet Directory',
    desc: 'Live Tor site directory from darknetlist.is with up/down status and onion URLs.',
    Component: lazy(() => import('./DarknetList')),
  },
  {
    id: 'deepdark',
    label: 'DeepDarkCTI',
    desc: 'DeepDark CTI sources - vetted onion feeds.',
    Component: lazy(() => import('./DeepDarkCTI')),
  },
  {
    id: 'crime',
    label: 'Cybercrime',
    desc: 'Cybercrime ecosystem intelligence - actors, services, pricing.',
    Component: lazy(() => import('./CyberCrime')),
  },
  {
    id: 'infostealer',
    label: 'Infostealer Logs',
    desc: 'Infostealer log analysis - credentials, cookies, system fingerprints.',
    Component: lazy(() => import('./Infostealer')),
  },
  {
    id: 'leaks',
    label: 'Secret Leaks',
    desc: 'Secret and credential leak monitoring across paste sites.',
    Component: lazy(() => import('./SecretLeaks')),
  },
  {
    id: 'recon',
    label: 'Dark Web Recon',
    desc: 'Search onion sites, look up hidden-service metadata, check BTC abuse and Tor exit nodes.',
    Component: lazy(() => import('./DarkWebRecon')),
  },
  {
    id: 'playbook',
    label: 'Research Playbook',
    desc: 'Dark-web research methodology, OPSEC protocol and investigator workflow.',
    Component: lazy(() => import('./DarkWebPlaybook')),
  },
  {
    id: 'onion-watch',
    label: 'Onion Watch',
    desc: 'Onion service monitoring - uptime, content changes and new service discovery.',
    Component: lazy(() => import('../dfir/OnionWatch')),
  },
  {
    id: 'darknyx',
    label: 'DarkNyx Replica',
    desc: 'Dark web search shell with ransomware leak tracking, Telegram posts, marketplace trends and safety checkers.',
    Component: lazy(() => import('./DarkNyx')),
  },
];

export default function DarkWebHub(): JSX.Element {
  return (
    <CategoryHub
      title="Dark Web Hub"
      description="One surface for dark-web and cybercrime intelligence: monitoring, markets, onion directories, infostealer logs, leaks, recon tools and research playbooks. Ransomware and breach surfaces live in the Ransomware Hub."
      icon={<Globe size={28} />}
      tabs={tabs}
    />
  );
}
