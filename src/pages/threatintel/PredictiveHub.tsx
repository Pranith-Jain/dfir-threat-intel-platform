import { lazy, type JSX } from 'react';
import { LineChart } from 'lucide-react';
import { CategoryHub, type CategoryHubTab } from '../../components/threatintel/CategoryHub';

const tabs: CategoryHubTab[] = [
  {
    id: 'dashboard',
    label: 'Intel Dashboard',
    desc: 'Program health, feed reliability, snapshot metrics, maturity and quick actions.',
    Component: lazy(() => import('./IntelDashboard')),
  },
  {
    id: 'soc-dashboard',
    label: 'SOC Dashboards',
    desc: 'Ransomware activity, vulnerability index and IOC stream with consensus scoring.',
    Component: lazy(() => import('./SocDashboard')),
  },
  {
    id: 'globe',
    label: 'Unified Globe',
    desc: 'Live Pulse events across layers, breach victims and CyberView on one globe with a patch dock.',
    Component: lazy(() => import('./UnifiedGlobe')),
  },
  {
    id: 'cyberpulse',
    label: 'CyberPulse',
    desc: 'Live breach, leak and intel incident tracker across X, Telegram, Reddit and Bluesky.',
    Component: lazy(() => import('./CyberPulse')),
  },
  {
    id: 'threat-pulse',
    label: 'Threat Pulse',
    desc: 'Threat-pulse tracking - actor activity, campaign spikes, geo shifts.',
    Component: lazy(() => import('./ThreatPulse')),
  },
  {
    id: 'certstream',
    label: 'CertStream',
    desc: 'Certificate transparency live feed.',
    Component: lazy(() => import('./CertStreamLive')),
  },
  {
    id: 'metrics',
    label: 'Metrics',
    desc: 'Ten-panel metrics board.',
    Component: lazy(() => import('./Metrics')),
  },
  {
    id: 'predictions',
    label: 'Predictions',
    desc: 'Forward-looking threat predictions with confidence.',
    Component: lazy(() => import('./Predictions')),
  },
  {
    id: 'predictive',
    label: 'Predictive Intel',
    desc: 'AI-driven threat forecasting from current trends.',
    Component: lazy(() => import('./PredictiveIntel')),
  },
  {
    id: 'live-center',
    label: 'Live Center',
    desc: 'Browser-based live OSINT tools with install, example and reference URL per tool.',
    Component: lazy(() => import('./LiveCenter')),
  },
];

export default function PredictiveHub(): JSX.Element {
  return (
    <CategoryHub
      title="Dashboards & Predictive Hub"
      description="One surface for dashboards and forecasting: program health, SOC panels, the unified globe, CyberPulse, threat pulse, metrics, predictions and live OSINT tools."
      icon={<LineChart size={28} />}
      tabs={tabs}
    />
  );
}
