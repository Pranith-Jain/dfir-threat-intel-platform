import { Suspense, lazy, useState } from 'react';
import { TabLoader } from '../../components/ui/TabLoader';
import { DataPageLayout } from '../../components/DataPageLayout';
import { Activity } from 'lucide-react';
import { PostAnalysisButton } from '../../components/threatintel/PostAnalysisButton';

const FeedStatus = lazy(() => import('./FeedStatus'));
const CollectionSlo = lazy(() => import('./CollectionSlo'));
const SourceReliability = lazy(() => import('./SourceReliability'));

type TabId = 'status' | 'slo' | 'grades';

const TABS: Array<{ id: TabId; label: string; desc: string }> = [
  { id: 'status', label: 'Operational Status', desc: 'Feed health status for every upstream-backed feed' },
  { id: 'slo', label: 'SLO Metrics', desc: 'Uptime %, staleness, reliability grades per collector' },
  { id: 'grades', label: 'Trust Grades', desc: 'NATO Admiralty Code (A-F) grading for all sources' },
];

export default function SourceHealth(): JSX.Element {
  const [activeTab, setActiveTab] = useState<TabId>('status');

  return (
    <DataPageLayout
      backTo="/threatintel"
      icon={<Activity size={28} />}
      title="Source Health"
      description="Unified source health dashboard - operational status, SLO metrics, and trust grades for all data sources."
    >
      <nav className="flex flex-wrap gap-1 border-b border-line-1 mb-6" aria-label="Source health">
        {TABS.map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setActiveTab(t.id)}
            className={`border-b-2 px-3 py-2 font-mono text-sm font-semibold transition-colors ${
              activeTab === t.id
                ? 'border-rose-600 text-rose-600 dark:border-rose-400 dark:text-rose-400'
                : 'border-transparent text-slate-500 hover:text-slate-700 dark:hover:text-slate-300'
            }`}
            aria-selected={activeTab === t.id}
            role="tab"
          >
            {t.label}
          </button>
        ))}
      </nav>

      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <p className="text-xs font-mono text-muted">{TABS.find((t) => t.id === activeTab)?.desc}</p>
        <PostAnalysisButton
          title={`Source Health: ${TABS.find((t) => t.id === activeTab)?.label ?? activeTab}`}
          description={TABS.find((t) => t.id === activeTab)?.desc ?? ''}
          source="Source Health"
        />
      </div>

      <div role="tabpanel">
        <Suspense fallback={<TabLoader />}>
          {activeTab === 'status' && <FeedStatus />}
          {activeTab === 'slo' && <CollectionSlo />}
          {activeTab === 'grades' && <SourceReliability />}
        </Suspense>
      </div>
    </DataPageLayout>
  );
}
