/**
 * Index-only hub landing shared by the threat-intel and DFIR hubs.
 *
 * Every page in a category already has its own direct, bookmarkable URL in a
 * hub registry (registry -> App route -> pages-index -> Cmd+K). The hub
 * landing is a catalogue of links — one canonical URL per page, no duplicate
 * lazy imports, no embedded tab copies. The hub's own landing entry is
 * excluded from the grid so it never links to itself.
 *
 * Legacy `?view=<tabId>` (and DFIR `?tab=<id>`) links still land on the real
 * page: they redirect to its direct URL.
 */
import type { ReactNode } from 'react';
import { Link, Navigate, useLocation, useSearchParams } from 'react-router-dom';
import { ArrowUpRight, type LucideIcon } from 'lucide-react';
import { DataPageLayout } from '../DataPageLayout';
import { HUB_META } from '../../data/threatintel-hubs';

export interface HubIndexPage {
  path: string;
  tabId: string;
  label: string;
  desc: string;
  badge?: string;
  icon?: LucideIcon;
}

export interface HubIndexHub {
  id: string;
  label: string;
  blurb: string;
  icon: LucideIcon;
  pages: readonly HubIndexPage[];
}

interface HubIndexProps {
  /** Hub id. Omit to resolve the hub from the current pathname. */
  hubId?: string;
  /** Registry to read from. Defaults to the threat-intel registry. */
  registry?: readonly HubIndexHub[];
  /** Base path used for the back link. Defaults to /threatintel. */
  basePath?: string;
  /** Back-link label. Defaults to "Threat Intel". */
  backLabel?: string;
  /** Registry file shown in the footer. */
  registryFile?: string;
  /** Optional suffix added to the hub title (e.g. " Hub"). */
  titleSuffix?: string;
  /** Optional content rendered above the link grid. */
  header?: ReactNode;
}

export function HubIndex({
  hubId,
  registry = HUB_META,
  basePath = '/threatintel',
  backLabel = 'Threat Intel',
  registryFile = 'src/data/threatintel-hubs.ts',
  titleSuffix = '',
  header,
}: HubIndexProps): JSX.Element {
  const { pathname } = useLocation();
  const [params] = useSearchParams();
  const hub = hubId
    ? registry.find((h) => h.id === hubId)
    : registry.find((h) => h.pages.some((p) => p.path === pathname));

  if (!hub) {
    return (
      <DataPageLayout
        backTo={basePath}
        backLabel={backLabel}
        icon={<ArrowUpRight size={28} />}
        title="Unknown hub"
        description={`No hub registry entry for "${hubId ?? pathname}".`}
      >
        <p className="text-sm text-muted">Add the hub to {registryFile} first.</p>
      </DataPageLayout>
    );
  }

  const Icon = hub.icon;
  // A hub's landing page is itself registered so direct routing/sidebar work;
  // never render it as a card inside its own index.
  const pages = hub.pages.filter((p) => p.path !== pathname);
  const legacyView = params.get('view') ?? params.get('tab');
  if (legacyView) {
    const target = pages.find((p) => p.tabId === legacyView || p.path.endsWith(`/${legacyView}`));
    if (target) return <Navigate to={target.path} replace />;
  }

  return (
    <DataPageLayout
      backTo={basePath}
      backLabel={backLabel}
      icon={<Icon size={28} />}
      title={`${hub.label}${titleSuffix}`}
      description={`${hub.blurb} Pick a page below — every page has its own bookmarkable URL.`}
      maxWidthClass="max-w-7xl"
    >
      {header}
      <nav aria-label={`${hub.label} pages`} className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
        {pages.map((page) => {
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
        {pages.length} pages in this category · registry:{' '}
        <code className="rounded bg-surface-200 px-1">{registryFile}</code>
      </p>
    </DataPageLayout>
  );
}

export default HubIndex;
