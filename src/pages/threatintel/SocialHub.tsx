import { lazy, type JSX } from 'react';
import { Radio } from 'lucide-react';
import { CategoryHub, type CategoryHubTab } from '../../components/threatintel/CategoryHub';

const tabs: CategoryHubTab[] = [
  {
    id: 'firehose',
    label: 'Social Firehose',
    desc: 'Multi-platform social media firehose.',
    Component: lazy(() => import('./SocialFirehose')),
  },
  {
    id: 'news',
    label: 'Tech & AI News',
    desc: 'Tech and AI news aggregation.',
    Component: lazy(() => import('../dfir/TechAiNews')),
  },
  {
    id: 'crypto-scam',
    label: 'Crypto Scam Feed',
    desc: 'Crypto scam feed - wallet addresses, drainers, phishing sites.',
    Component: lazy(() => import('./CryptoScamFeed')),
  },
  {
    id: 'telegram',
    label: 'Telegram Hub',
    desc: 'Unified Telegram CTI workspace - search, KPIs, leak monitor, IOC pipeline, channel discovery.',
    Component: lazy(() => import('./TelegramHub')),
  },
];

export default function SocialHub(): JSX.Element {
  return (
    <CategoryHub
      title="Social Hub"
      description="One surface for live social feeds: the multi-platform firehose, tech and AI news, crypto-scam tracking and the Telegram intelligence hub."
      icon={<Radio size={28} />}
      tabs={tabs}
    />
  );
}
