import { lazy, Suspense, type JSX } from 'react';
import { useSearchParams } from 'react-router-dom';
import { PageMeta } from '../../components/PageMeta';
import UnifiedGlobeView from './UnifiedGlobeView';

/**
 * PANOPTICON Globe — the single consolidated surface.
 *
 * Four modules, one page:
 *   unified   — merged, deduplicated globe (the unique view)
 *   pulse     — the complete Global Pulse workbench
 *   situation — the complete Global Hack Map situation room
 *   cyberview — all five replicated CyberView surfaces as sub-tabs
 *
 * The three source pages are no longer separate routes; their old URLs are
 * compatibility redirects into `?module=` deep links. Their full components
 * are embedded here so every feature works exactly as before.
 */

const GlobalPulse = lazy(() => import('./GlobalPulse'));
const GlobalHackMap = lazy(() => import('./GlobalHackMap'));
const CyberViewHome = lazy(() => import('./cyberview/CyberViewHome'));
const CyberViewVulnerabilities = lazy(() => import('./cyberview/CyberViewVulnerabilities'));
const CyberViewArchive = lazy(() => import('./cyberview/CyberViewArchive'));
const CyberViewTrends = lazy(() => import('./cyberview/CyberViewTrends'));
const CyberViewTabletop = lazy(() => import('./cyberview/CyberViewTabletop'));

type Module = 'unified' | 'pulse' | 'situation' | 'cyberview';
type CyberViewTab = 'map' | 'vulnerabilities' | 'archive' | 'trends' | 'exercise';

const MODULES: Array<{ id: Module; label: string; sub: string }> = [
  { id: 'unified', label: 'Unified Globe', sub: 'all sources, one map' },
  { id: 'pulse', label: 'Global Pulse', sub: 'live feeds & layers' },
  { id: 'situation', label: 'Situation Room', sub: 'breaches & patch now' },
  { id: 'cyberview', label: 'CyberView', sub: 'verified events & workbench' },
];

const CYBERVIEW_TABS: Array<{ id: CyberViewTab; label: string }> = [
  { id: 'map', label: 'Event map' },
  { id: 'vulnerabilities', label: 'Vulnerabilities' },
  { id: 'archive', label: 'Archive' },
  { id: 'trends', label: 'Trends' },
  { id: 'exercise', label: 'Exercise' },
];

function readModule(value: string | null): Module {
  return value === 'pulse' || value === 'situation' || value === 'cyberview' ? value : 'unified';
}

function readCyberViewTab(value: string | null): CyberViewTab {
  return value === 'vulnerabilities' || value === 'archive' || value === 'trends' || value === 'exercise'
    ? value
    : 'map';
}

export default function UnifiedGlobe(): JSX.Element {
  const [params, setParams] = useSearchParams();
  const module = readModule(params.get('module'));
  const cvTab = readCyberViewTab(params.get('view'));

  const select = (next: Module) => {
    setParams(next === 'unified' ? {} : { module: next }, { replace: false });
  };
  const selectCyberViewTab = (next: CyberViewTab) => {
    setParams({ module: 'cyberview', view: next === 'map' ? 'map' : next }, { replace: false });
  };

  const scrollable = module === 'pulse' || module === 'cyberview';

  return (
    <div className="flex h-dvh w-full flex-col overflow-hidden bg-surface-100 dark:bg-[#070b13]">
      <PageMeta
        title="PANOPTICON Globe — unified threat situation room"
        description="One page combining the live Global Pulse feed, the Global Hack Map situation room and all CyberView surfaces on a single globe."
        section="Threat Intel"
        canonicalPath="/threatintel/globe"
      />

      <div className="shrink-0 border-b border-line-1 bg-surface-100/95 dark:bg-[#0b101b]/95 backdrop-blur">
        <div className="flex flex-wrap items-center gap-2 px-3 py-2">
          <span className="mr-2 font-display text-sm font-semibold tracking-tight text-heading">
            PANOPTICON <span className="text-cyan-500">Globe</span>
          </span>
          {MODULES.map((m) => (
            <button
              key={m.id}
              onClick={() => select(m.id)}
              aria-pressed={module === m.id}
              title={m.sub}
              className={`rounded-full border px-3 py-1.5 text-xs font-medium transition-colors ${
                module === m.id
                  ? 'border-cyan-500 bg-cyan-500/10 text-cyan-600 dark:text-cyan-300'
                  : 'border-line-1 text-muted hover:border-cyan-400'
              }`}
            >
              {m.label}
            </button>
          ))}
          <a href="/threatintel/catalog" className="ml-auto text-xs text-muted hover:text-heading">
            All tools ↗
          </a>
        </div>
        {module === 'cyberview' && (
          <div className="flex flex-wrap items-center gap-1 border-t border-line-1 px-3 py-1.5">
            {CYBERVIEW_TABS.map((t) => (
              <button
                key={t.id}
                onClick={() => selectCyberViewTab(t.id)}
                aria-pressed={cvTab === t.id}
                className={`rounded px-3 py-1 font-mono text-xs transition-colors ${
                  cvTab === t.id ? 'bg-brand-600 text-on-fill' : 'text-muted hover:bg-wash hover:text-heading'
                }`}
              >
                {t.label}
              </button>
            ))}
            <span className="ml-auto text-[10px] text-muted">Replicated factual metadata · deep links only</span>
          </div>
        )}
      </div>

      <div className={`min-h-0 flex-1 ${scrollable ? 'overflow-auto' : 'overflow-hidden'}`}>
        <Suspense fallback={<ModuleLoading />}>
          {module === 'unified' && <UnifiedGlobeView />}
          {module === 'pulse' && <GlobalPulse />}
          {module === 'situation' && <GlobalHackMap bare />}
          {module === 'cyberview' && cvTab === 'map' && (
            <div className="px-4 py-6">
              <CyberViewHome bare />
            </div>
          )}
          {module === 'cyberview' && cvTab === 'vulnerabilities' && (
            <div className="px-4 py-6">
              <CyberViewVulnerabilities bare />
            </div>
          )}
          {module === 'cyberview' && cvTab === 'archive' && (
            <div className="px-4 py-6">
              <CyberViewArchive bare />
            </div>
          )}
          {module === 'cyberview' && cvTab === 'trends' && (
            <div className="px-4 py-6">
              <CyberViewTrends bare />
            </div>
          )}
          {module === 'cyberview' && cvTab === 'exercise' && (
            <div className="px-4 py-6">
              <CyberViewTabletop bare />
            </div>
          )}
        </Suspense>
      </div>
    </div>
  );
}

function ModuleLoading(): JSX.Element {
  // Skeleton, not a centred spinner: the shell keeps its place in the layout
  // while the module chunk loads, so nothing jumps when the data arrives.
  return (
    <div className="h-full w-full space-y-3 p-6" role="status" aria-busy="true" aria-label="Loading module">
      <div className="h-8 w-64 rounded-control bg-track animate-pulse" />
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {[0, 1, 2, 3].map((i) => (
          <div key={i} className="h-20 rounded-card bg-track animate-pulse" />
        ))}
      </div>
      <div className="h-64 rounded-card bg-track animate-pulse" />
    </div>
  );
}
