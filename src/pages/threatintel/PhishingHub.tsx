import { lazy, type JSX } from 'react';
import { ShieldAlert } from 'lucide-react';
import { CategoryHub, type CategoryHubTab } from '../../components/threatintel/CategoryHub';

const tabs: CategoryHubTab[] = [
  {
    id: 'phish',
    label: 'Phish Feed',
    desc: 'Phishing feed aggregation - fresh URLs and lure analysis.',
    Component: lazy(() => import('./PhishFeed')),
  },
  {
    id: 'urls',
    label: 'Phishing Wordlists',
    desc: 'Phishing hunting wordlists - brand, gift-card, sextortion, BEC.',
    Component: lazy(() => import('./PhishingWordlists')),
  },
  {
    id: 'scam',
    label: 'Scam Watch',
    desc: 'Scam watch and monitoring - pig-butchering, romance, investment.',
    Component: lazy(() => import('../dfir/ScamWatch')),
  },
];

export default function PhishingHub(): JSX.Element {
  return (
    <CategoryHub
      title="Phishing Hub"
      description="One surface for phishing defense: the phish feed, hunting wordlists and scam watch."
      icon={<ShieldAlert size={28} />}
      tabs={tabs}
    />
  );
}
