/**
 * Index-only hub landing.
 *
 * Every page in a category already has its own direct, bookmarkable URL in
 * src/data/threatintel-hubs.ts (registry -> App route -> pages-index -> Cmd+K).
 * The landing page used to re-embed those same components as tabs via
 * CategoryHub, so each page existed twice: /<hub>/<page> and /<hub>/hub?view=<page>.
 * This renders the registry as a catalog of links instead — one canonical URL
 * per page, no duplicate lazy imports, no tab arrays to drift.
 *
 * Legacy ?view=<tabId> links still work: they redirect to the direct page.
 */
import { Link, Navigate, useSearchParams } from 'react-router-dom';
import { ArrowUpRight } from 'lucide-react';
import { DataPageLayout } from '../DataPageLayout';
import { HUB_META } from '../../data/threatintel-hubs';

export function HubIndex({ hubId }: { hubId: string }): JSX.Element {
  const [params] = useSearchParams();
  const hub = HUB_META.find((h) => h.id === hubId);

  if (!hub) {
    return (
      <DataPageLayout
        backTo="/threatintel"
        icon={<ArrowUpRight size={28} />}
        title="Unknown hub"
        description={`No hub registry entry for "${hubId}".`}
      >
        <p className="text-sm text-muted">Add the hub to src/data/threatintel-hubs.ts first.</p>
      </DataPageLayout>
    );
  }

  const Icon = hub.icon;
  const legacyView = params.get('view');
  if (legacyView) {
    const target = hub.pages.find((p) => p.tabId === legacyView || p.path.endsWith(`/${legacyView}`));
    if (target) return <Navigate to={target.path} replace />;
  }

  return (
    <DataPageLayout
      backTo="/threatintel"
      backLabel="Threat Intel"
      icon={<Icon size={28} />}
      title={hub.label}
      description={`${hub.blurb} Pick a page below — every page has its own bookmarkable URL.`}
      maxWidthClass="max-w-7xl"
    >
      <nav aria-label={`${hub.label} pages`} className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
        {hub.pages.map((page) => {
          const PageIcon = page.icon ?? Icon;
          return (
            <Link
              key={page.path}
              to={page.path}
              className="surface-card group flex flex-col gap-2 rounded-xl border border-line-1 p-4 transition-colors hover:border-brand-500/40"
            >
              <span className="flex items-center gap-2">
                <PageIcon size={16} className="shrink-0 text-accent-text" aria-hidden="true" />
                <span className="text-sm font-semibold text-heading group-hover:text-accent-text">{page.label}</span>
                {page.badge && (
                  <span className="ml-auto rounded-control border border-line-1 px-1.5 py-0.5 font-mono text-[9px] uppercase text-muted">
                    {page.badge}
                  </span>
                )}
              </span>
              <span className="text-mini leading-relaxed text-muted">{page.desc}</span>
              <span className="mt-auto truncate font-mono text-[10px] text-muted">{page.path}</span>
            </Link>
          );
        })}
      </nav>
      <p className="mt-4 text-micro text-muted">
        {hub.pages.length} pages in this category · registry:{' '}
        <code className="rounded bg-surface-200 px-1">src/data/threatintel-hubs.ts</code>
      </p>
    </DataPageLayout>
  );
}

export default HubIndex;
