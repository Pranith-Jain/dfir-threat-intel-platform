import { Suspense, lazy } from 'react';
import { useSearchParams } from 'react-router-dom';
import { TabLoader } from '../../components/ui/TabLoader';
import { DataPageLayout } from '../../components/DataPageLayout';
import { Bug } from 'lucide-react';

const CveList = lazy(() => import('./CveList'));
const RdintelCve = lazy(() => import('./RdintelCve'));
const Tldrcve = lazy(() => import('./Tldrcve'));
const CveTrends = lazy(() => import('./CveTrends'));
const NdayDiscussed = lazy(() => import('./NdayDiscussed'));
const OffseqThreats = lazy(() => import('./Offseq'));
const OffseqMap = lazy(() => import('./OffseqMap'));
const CveExploits = lazy(() => import('./CveExploits'));
const CveDigest = lazy(() => import('./CveDigest'));
const ExploitableCves = lazy(() => import('./ExploitableCves'));
const CisaKevCatalog = lazy(() => import('./CisaKevCatalog'));
const K8sCve = lazy(() => import('./K8sCve'));
const CertInAdvisories = lazy(() => import('./CertInAdvisories'));
const PocScanner = lazy(() => import('./PocScanner'));
const CyberNewsFeed = lazy(() => import('./CyberNewsFeed'));
const CveHealthCheck = lazy(() => import('./CveHealthCheck'));
const ZeroWire = lazy(() => import('./ZeroWire'));
const VulnSocial = lazy(() => import('./VulnSocial'));
const GithubAdvisories = lazy(() => import('./GithubAdvisories'));
const Cantina = lazy(() => import('./Cantina'));
const Ticsg = lazy(() => import('./Ticsg'));
const SecureFlow = lazy(() => import('./SecureFlow'));
const CveResourcesCatalog = lazy(() => import('../dfir/CveResourcesCatalog'));
const CveTriage = lazy(() => import('./CveTriage'));

type TabId =
  | 'rdintel'
  | 'tldrcve'
  | 'all'
  | 'trending'
  | 'discussed'
  | 'offseq'
  | 'offseq-map'
  | 'exploits'
  | 'digest'
  | 'exploitable'
  | 'kev'
  | 'k8s'
  | 'cert-in'
  | 'poc'
  | 'news'
  | 'health'
  | 'zero-wire'
  | 'vulnsocial'
  | 'advisories'
  | 'cantina'
  | 'ticsg'
  | 'secureflow'
  | 'resources'
  | 'triage';

const TABS: Array<{ id: TabId; label: string; desc: string }> = [
  {
    id: 'rdintel',
    label: 'RDIntel CVE',
    desc: 'Mirror of rdintel.com/cve: corpus counters, cves.io attention ranking, all-time top threats, and recent CVEs enriched with CVSS, EPSS, KEV and PoC counts',
  },
  {
    id: 'tldrcve',
    label: 'Plain English',
    desc: 'Latest plain-English CVE write-ups and patch verdicts from tldrcve.com, graded on its four-step scare-o-meter',
  },
  { id: 'all', label: 'All Recent', desc: 'NVD + KEV + MyThreatIntel + cvefeed.io + CVE Telegram channels + EPSS' },
  {
    id: 'trending',
    label: 'Trending',
    desc: 'CVEs trending on social media (cvemon) with CVSS, KEV, EPSS and exploit status — discussion ahead of confirmation',
  },
  {
    id: 'discussed',
    label: 'Discussed (nday)',
    desc: 'CVEs researchers posted about on X in the last 7 days (nday.land), ranked by how many researchers mentioned them — attention, not exploitation',
  },
  {
    id: 'offseq',
    label: 'OffSeq Threats',
    desc: 'OffSeq Threat Radar threat database — aggregated vulnerability, malware and campaign reports with severity, CVSS and exploit signals',
  },
  {
    id: 'offseq-map',
    label: 'OffSeq Map',
    desc: 'Countries named in OffSeq threat reports over the last 30 days, shaded by how often they appear',
  },
  {
    id: 'exploits',
    label: 'Exploits',
    desc: 'Public exploit and PoC records indexed by ExploitGrid — the "does working code exist?" question, separate from the new-CVE feed',
  },
  {
    id: 'digest',
    label: '24h Digest',
    desc: 'Every CVE published in the last 24 hours, anchored on ctiwatch — the complete window, not a sample',
  },
  {
    id: 'exploitable',
    label: 'Exploitable',
    desc: 'CVEs with known exploits from vendor labs, security research, and KEV',
  },
  { id: 'kev', label: 'CISA KEV', desc: 'CISA Known Exploited Vulnerabilities catalog with filtering and CSV export' },
  {
    id: 'poc',
    label: 'PoC Scanner',
    desc: 'Search GitHub for public exploit/PoC repositories - stars, code, and metadata',
  },
  { id: 'news', label: 'Cyber News', desc: '11-source security news feed across 5 tiers - advisories to community' },
  { id: 'k8s', label: 'Kubernetes', desc: 'Kubernetes-specific CVE feed from official security advisories' },
  {
    id: 'cert-in',
    label: 'CERT-In',
    desc: 'Indian CERT advisories (CIAD-YYYY-NNNN) with severity, products, and CVE mapping',
  },
  { id: 'health', label: 'Health', desc: 'Data pipeline health - NVD, EPSS, KEV, GitHub, and Exploit-DB status' },
  {
    id: 'vulnsocial',
    label: 'VulnSocial',
    desc: 'Working replication of vulnsocial.com — radar/PoC/exploited hubs, 52k-CVE catalog, technical briefs, vendor and industry directories, plus per-CVE triage decisions, SLA, CVSS and artifact links.',
  },
  {
    id: 'advisories',
    label: 'Advisories',
    desc: 'GitHub security advisories with affected versions and patch references',
  },
  {
    id: 'cantina',
    label: 'Cantina Intel',
    desc: 'Seven public advisory feeds from Cantina Intel — maintainer-published GHSA/CVEs before GitHub review, plus ecosystem, exploited and malicious-package streams',
  },
  {
    id: 'ticsg',
    label: 'tic.sg',
    desc: 'tic.sg TLP:CLEAR advisories — upstream tier, CVSS, EPSS and CISA KEV flags with multi-SIEM detection coverage; metadata mirror only',
  },
  {
    id: 'secureflow',
    label: 'SecureFlow',
    desc: 'SecureFlow aggregated security stream — Chinese security communities, HackerOne and ZDI articles; CVE ids are title mentions, not verified advisories',
  },
  {
    id: 'resources',
    label: 'Resources',
    desc: 'CVE resource catalogs - patch priority, exploit DB and vendor bulletins',
  },
  {
    id: 'triage',
    label: 'Triage',
    desc: 'Score one CVE, order a patch list, and track what changed this week',
  },
  {
    id: 'zero-wire',
    label: 'Zero Wire',
    desc: 'Cloudflare Radar Zero Wire — analyst security briefings with patch actions and WAF coverage, plus the 100 most recently published CVEs with CVSS severity',
  },
];

export default function CveIntel(): JSX.Element {
  const [params, setParams] = useSearchParams();
  // Derive the tab from the URL on every render (not just mount state init)
  // so back/forward, redirects that append ?tab=, and manual URL edits all
  // land on the right tab; clicks write ?tab= back so refresh/share keep it.
  const urlTab = params.get('tab');
  const activeTab: TabId = urlTab && TABS.some((t) => t.id === urlTab) ? (urlTab as TabId) : 'rdintel';

  const selectTab = (id: TabId) => {
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        next.set('tab', id);
        return next;
      },
      { replace: true }
    );
  };

  return (
    <DataPageLayout
      backTo="/threatintel"
      icon={<Bug size={28} />}
      title="CVE Intelligence"
      description={
        <>
          Unified CVE intelligence: <strong>plain-English tldrcve verdicts</strong>,{' '}
          <strong>RD Intelligence corpus stats</strong>, <strong>cves.io attention ranking</strong>, NVD + KEV + EPSS
          enrichment, OffSeq threat radar (threats and map), VulnSocial decision data, Cloudflare Radar Zero Wire
          briefings and CVEs, Cantina Intel and tic.sg advisories, the SecureFlow article stream, GitHub advisories,
          exploit availability, and Kubernetes advisories. Scores are upstream values, refreshed on their own schedules.
        </>
      }
    >
      <nav className="flex flex-wrap gap-1 border-b border-line-1 mb-6" aria-label="CVE intelligence" role="tablist">
        {TABS.map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => selectTab(t.id)}
            className={`border-b-2 px-3 py-2 font-mono text-sm font-semibold transition-colors ${
              activeTab === t.id
                ? 'border-rose-600 text-rose-600 dark:border-rose-400 dark:text-rose-400'
                : 'border-transparent text-slate-500 hover:text-slate-700 dark:hover:text-slate-300'
            }`}
            aria-selected={activeTab === t.id}
            aria-controls={`tabpanel-${t.id}`}
            id={`tab-${t.id}`}
            role="tab"
          >
            {t.label}
          </button>
        ))}
      </nav>

      <p className="text-xs font-mono text-muted mb-4">{TABS.find((t) => t.id === activeTab)?.desc}</p>

      <div role="tabpanel" id={`tabpanel-${activeTab}`} aria-labelledby={`tab-${activeTab}`}>
        <Suspense fallback={<TabLoader />}>
          {activeTab === 'rdintel' && <RdintelCve bare />}
          {activeTab === 'tldrcve' && <Tldrcve bare />}
          {activeTab === 'all' && <CveList bare />}
          {activeTab === 'trending' && <CveTrends />}
          {activeTab === 'discussed' && <NdayDiscussed />}
          {activeTab === 'offseq' && <OffseqThreats bare />}
          {activeTab === 'offseq-map' && <OffseqMap />}
          {activeTab === 'exploits' && <CveExploits />}
          {activeTab === 'digest' && <CveDigest bare />}
          {activeTab === 'exploitable' && <ExploitableCves bare />}
          {activeTab === 'kev' && <CisaKevCatalog bare />}
          {activeTab === 'poc' && <PocScanner bare />}
          {activeTab === 'news' && <CyberNewsFeed />}
          {activeTab === 'k8s' && <K8sCve bare />}
          {activeTab === 'cert-in' && <CertInAdvisories bare />}
          {activeTab === 'health' && <CveHealthCheck bare />}
          {activeTab === 'zero-wire' && <ZeroWire bare />}
          {activeTab === 'vulnsocial' && <VulnSocial bare />}
          {activeTab === 'advisories' && <GithubAdvisories />}
          {activeTab === 'cantina' && <Cantina bare />}
          {activeTab === 'ticsg' && <Ticsg bare />}
          {activeTab === 'secureflow' && <SecureFlow bare />}
          {activeTab === 'resources' && <CveResourcesCatalog />}
          {activeTab === 'triage' && <CveTriage />}
        </Suspense>
      </div>
    </DataPageLayout>
  );
}
