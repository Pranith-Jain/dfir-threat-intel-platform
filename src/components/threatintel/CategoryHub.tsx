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
import { DataPageLayout } from '../DataPageLayout';
import { TabLoader } from '../ui/TabLoader';
import { PostAnalysisButton } from './PostAnalysisButton';
import { HubChrome } from './HubChrome';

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
      <HubChrome tabs={tabs} active={active} onChange={select} label={title} />

      <div role="tabpanel" id={`${baseId}-panel`} aria-labelledby={`${baseId}-tab-${current.id}`}>
        <Suspense fallback={<TabLoader />}>
          <Active />
        </Suspense>
      </div>
    </DataPageLayout>
  );
}
