/**
 * Shared tabbed hub shell used by the threat-intel category hubs.
 *
 * Each tab lazy-embeds an existing page component (rendered inside this
 * layout, so the nested DataPageLayout demotes its heading and hides its
 * back link). The active tab is kept in `?view=` (not `?tab=`) so an
 * embedded page that reads its own `?tab=` query keeps working unchanged.
 */
import { Suspense, useId, type ComponentType, type JSX, type ReactNode } from 'react';
import { useSearchParams } from 'react-router-dom';
import { LayoutGrid } from 'lucide-react';
import { DataPageLayout } from '../DataPageLayout';
import { TabLoader } from '../ui/TabLoader';
import { PostAnalysisButton } from './PostAnalysisButton';
import { HubTabBar } from './HubTabBar';

export interface CategoryHubTab {
  id: string;
  label: string;
  desc: string;
  Component: ComponentType;
}

export interface CategoryHubProps {
  title: string;
  description: string;
  icon: ReactNode;
  tabs: CategoryHubTab[];
  defaultTab?: string;
}

export function CategoryHub({ title, description, icon, tabs, defaultTab }: CategoryHubProps): JSX.Element {
  const baseId = useId();
  const [params, setParams] = useSearchParams();
  const fallback = defaultTab ?? tabs[0]?.id ?? '';
  const requested = params.get('view');
  const active = requested && tabs.some((t) => t.id === requested) ? requested : fallback;
  const current = tabs.find((t) => t.id === active) ?? tabs[0];

  const select = (id: string): void => {
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        // Clear a child page's ?tab so switching hubs does not carry a stale tab.
        next.delete('tab');
        if (id === fallback) next.delete('view');
        else next.set('view', id);
        return next;
      },
      { replace: true }
    );
  };

  if (!current) return <></>;
  const Active = current.Component;

  return (
    <DataPageLayout
      backTo="/threatintel"
      backLabel="Threat Intel"
      icon={icon}
      title={title}
      description={description}
      maxWidthClass="max-w-7xl"
      headerExtra={<PostAnalysisButton title={title} description={description} source={title} compact />}
    >
      <section className="mb-5 overflow-hidden rounded-xl border border-line-1 bg-surface-100/40">
        <div className="flex items-center justify-between gap-3 border-b border-line-1 px-4 py-2">
          <span className="inline-flex items-center gap-1.5 font-mono text-micro font-semibold uppercase tracking-wider text-muted">
            <LayoutGrid size={12} aria-hidden /> {tabs.length} sections
          </span>
          <span className="hidden font-mono text-micro text-muted sm:inline">Use ← → to move between sections</span>
        </div>
        <HubTabBar tabs={tabs} active={active} onChange={select} label={title} />
      </section>

      <div className="mb-5 flex items-start gap-3 rounded-xl border border-rose-500/20 bg-rose-500/[0.04] px-4 py-3">
        <span className="mt-0.5 shrink-0 rounded bg-rose-500/10 px-1.5 py-0.5 font-mono text-micro font-bold uppercase tracking-wider text-rose-700 dark:text-rose-300">
          {current.label}
        </span>
        <p className="text-xs leading-relaxed text-body">{current.desc}</p>
      </div>

      <div role="tabpanel" id={`${baseId}-panel`} aria-labelledby={`${baseId}-tab-${current.id}`}>
        <Suspense fallback={<TabLoader />}>
          <Active />
        </Suspense>
      </div>
    </DataPageLayout>
  );
}
