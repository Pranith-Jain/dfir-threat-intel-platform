import { lazy, type JSX } from 'react';
import { Rss } from 'lucide-react';
import { CategoryHub, type CategoryHubTab } from '../../components/threatintel/CategoryHub';

const tabs: CategoryHubTab[] = [
  {
    id: 'threatfeeds',
    label: 'Threat Feeds',
    desc: 'Curated threat intelligence feeds from 50+ providers.',
    Component: lazy(() => import('../dfir/ThreatFeeds')),
  },
  {
    id: 'mythreatintel',
    label: 'My Threat Intel',
    desc: 'My curated threat-intel feed - personal bookmarks and follows.',
    Component: lazy(() => import('./MyThreatIntel')),
  },
  {
    id: 'source-health',
    label: 'Feed Reliability',
    desc: 'Reliability scoring for each feed provider - uptime, freshness, accuracy, and trust grades.',
    Component: lazy(() => import('./SourceHealth')),
  },
  {
    id: 'detection-coverage',
    label: 'Detection Coverage',
    desc: 'Joins CISA KEV and EPSS against published detection rules to show coverage gaps.',
    Component: lazy(() => import('./DetectionCoverage')),
  },
  {
    id: 'threatcluster',
    label: 'ThreatCluster',
    desc: 'Replicated ThreatCluster feeds - trending clusters, CVEs, exploits, victims, IOC blocklist, MISP.',
    Component: lazy(() => import('./ThreatCluster')),
  },
  {
    id: 'tc-entities',
    label: 'Entity Intelligence',
    desc: 'ThreatCluster-derived entity profiles with frequency charts and a co-occurrence graph.',
    Component: lazy(() => import('./ThreatClusterEntities')),
  },
  {
    id: 'threaticon',
    label: 'Threaticon',
    desc: 'Replicated threaticon.com STIX 2.1 catalog - actors, malware, detection coverage and threat map.',
    Component: lazy(() => import('./Threaticon')),
  },
  {
    id: 'dphish',
    label: 'dPhish',
    desc: 'Public dPhish TAXII 2.1 phishing indicator feed.',
    Component: lazy(() => import('./Dphish')),
  },
  {
    id: 'offseq',
    label: 'OffSeq',
    desc: 'Aggregated threat-intel feed from radar.offseq.com with AI-enriched summaries.',
    Component: lazy(() => import('./Offseq')),
  },
  {
    id: 'ctiwatch',
    label: 'CTIWatch',
    desc: 'CTIWatch public database - IOCs, CVEs, KEV, actors and victims.',
    Component: lazy(() => import('./Ctiwatch')),
  },
  {
    id: 'destroylist',
    label: 'Destroylist',
    desc: 'Phishing and scam domain blacklist with local membership checks.',
    Component: lazy(() => import('./Destroylist')),
  },
  {
    id: 'living-threat',
    label: 'Living Threat',
    desc: 'Real-world incidents mapped to MITRE ATT&CK tactic and technique chains.',
    Component: lazy(() => import('./LivingThreat')),
  },
  {
    id: 'malwareanalyzer',
    label: 'MalwareAnalyzer',
    desc: 'Keyless multi-engine malware analysis - live URL feeds and IOC lookups.',
    Component: lazy(() => import('./MalwareAnalyzer')),
  },
  {
    id: 'cve-now',
    label: 'CVE.now Wire',
    desc: 'Deduplicated vulnerability feed merging CVE List, NVD, KEV, advisories and exploits.',
    Component: lazy(() => import('./CveNow')),
  },
  {
    id: 'incident-desk',
    label: 'Incident Desk',
    desc: 'Emergency briefings on live security incidents through an identity lens.',
    Component: lazy(() => import('./IncidentDesk')),
  },
  {
    id: 'threat-feed-catalog',
    label: 'Feed Catalog',
    desc: '181 MIT-licensed security RSS feeds in 15 categories - search, filter and subscribe.',
    Component: lazy(() => import('./ThreatFeedCatalog')),
  },
  {
    id: 'threatfeed-reader',
    label: 'Feed Reader',
    desc: 'In-site newsreader with dispatches, layouts, bookmarks and watchlists.',
    Component: lazy(() => import('./ThreatFeedReader')),
  },
];

export default function FeedHub(): JSX.Element {
  return (
    <CategoryHub
      title="Intel Feeds Hub"
      description="One surface for the platform's intel feeds: curated threat feeds, source reliability, replicated catalogs (ThreatCluster, Threaticon, OffSeq, CTIWatch), phishing blacklists, incident briefings and the feed reader."
      icon={<Rss size={28} />}
      tabs={tabs}
    />
  );
}
