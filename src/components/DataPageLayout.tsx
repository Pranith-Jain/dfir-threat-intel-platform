import { createContext, useContext, type ReactNode } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { ArrowLeft, Loader2, AlertTriangle, RefreshCw } from 'lucide-react';
import { backCategoryFor } from '../lib/back-link';
import { accentClassForPath, metaSectionForPath, productForPath } from '../lib/product-brands';
import { PageMeta } from './PageMeta';
import { EmptyState } from './ui/EmptyState';

/**
 * When a `DataPageLayout` is already mounted higher in the tree, nested
 * children (e.g. tab panels that also wrap in `DataPageLayout`) should
 * suppress their own back link to avoid duplicates.  The context carries
 * a single boolean - `true` when an ancestor layout is present.
 */
const DataPageLayoutContext = createContext(false);

/**
 * Returns `true` when the calling component is nested inside a
 * `DataPageLayout`.  Use this to conditionally hide a back link:
 *
 *     const insideLayout = useInsideDataPageLayout();
 *     {!insideLayout && <BackLink to="/threatintel">…</BackLink>}
 */
// eslint-disable-next-line react-refresh/only-export-components -- hook co-located with layout component
export function useInsideDataPageLayout(): boolean {
  return useContext(DataPageLayoutContext);
}

export interface DataPageLayoutProps {
  backTo: string;
  backLabel?: string;
  icon: ReactNode;
  title: string;
  description?: ReactNode;
  headerExtra?: ReactNode;
  loading?: boolean;
  error?: string | null;
  onRetry?: () => void;
  empty?: boolean;
  emptyMessage?: string;
  emptyIcon?: ReactNode;
  children?: ReactNode;
  className?: string;
  /** Container width cap. Defaults to max-w-5xl; pass e.g. max-w-7xl for wide/command-center pages. */
  maxWidthClass?: string;
  /** Suppress the back link. When true the component still provides the
   *  layout shell (title, description, error/loading/empty states) but
   *  skips rendering the ArrowLeft back link - useful when an ancestor
   *  `DataPageLayout` already renders one. */
  hideBack?: boolean;
  /** When set, skip the smart-back (`backCategoryFor`) lookup and use this
   *  path verbatim for the back link. Use for pages that are surfaced as
   *  cross-surface "cards" from a different parent (e.g. the Global Pulse
   *  snap on the portfolio home - the user came in from `/`, not from
   *  `/threatintel/catalog?cat=predictive`, so "back" should return to
   *  the portfolio home, not the threat-intel hub). */
  backToOverride?: string;
  /** Accent color for the H1 icon. When omitted, derived from the route
   *  (brand for CRUCIBLE/SCOUT, rose for PANOPTICON / CVE catalog). */
  accentClass?: string;
  /** Skip automatic <PageMeta> (e.g. when the page sets its own). */
  skipMeta?: boolean;
  /** Optional meta description override when `description` is not a string. */
  metaDescription?: string;
  /** Suppress the title/description/headerExtra header block. Use when this
   *  layout is embedded inside a parent page that already provides a header
   *  (e.g. a hub tab panel) so the heading isn't duplicated. The loading /
   *  error / empty scaffolding is still rendered. */
  hideHeader?: boolean;
}

function descriptionText(description: ReactNode | undefined, metaDescription?: string): string | undefined {
  if (metaDescription) return metaDescription;
  if (typeof description === 'string') return description;
  return undefined;
}

export function DataPageLayout({
  backTo,
  backLabel,
  icon,
  title,
  description,
  headerExtra,
  loading,
  error,
  onRetry,
  empty,
  emptyMessage = 'Nothing here yet.',
  emptyIcon,
  children,
  className,
  maxWidthClass = 'max-w-5xl',
  hideBack = false,
  backToOverride,
  accentClass,
  skipMeta = false,
  metaDescription,
  hideHeader = false,
}: DataPageLayoutProps): JSX.Element {
  // Smart back target: return to the category-filtered hub the user likely came
  // from (e.g. /threatintel/c/knowledge) when one is mapped for this route, else
  // fall back to the explicit backTo. Mirrors the shared BackLink behavior so
  // migrating a page onto this shell preserves its category-aware back-link.
  // `backToOverride` (when set) bypasses the smart-back entirely - used for
  // pages surfaced as cross-surface cards where "back" should return to the
  // parent surface (e.g. portfolio home), not the threatintel hub.
  const { pathname } = useLocation();
  const insideLayout = useInsideDataPageLayout();
  const product = productForPath(pathname);
  const backTarget = backToOverride ?? backCategoryFor(pathname) ?? backTo;
  const resolvedBackLabel = backLabel ?? product.backLabel;
  const resolvedAccent = accentClass ?? accentClassForPath(pathname);
  const metaDesc = descriptionText(description, metaDescription);

  return (
    <div className={`${maxWidthClass} mx-auto px-4 sm:px-8 py-12 text-heading ${className ?? ''}`}>
      {/* Outermost layout owns document meta so every tool page gets a
          product-scoped title without each page wiring PageMeta by hand. */}
      {!insideLayout && !skipMeta && (
        <PageMeta
          title={title}
          description={metaDesc}
          section={metaSectionForPath(pathname)}
          canonicalPath={pathname}
        />
      )}

      {!hideBack && !insideLayout && (
        <Link
          to={backTarget}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 -ml-3 text-tool text-muted hover:text-heading dark:hover:text-white hover:bg-surface-300 dark:hover:bg-wash rounded-xl mb-8 font-mono transition-colors"
        >
          <ArrowLeft size={14} /> {resolvedBackLabel}
        </Link>
      )}

      {!hideHeader && (
        <div className="animate-fade-in-up mb-10">
          {/* Nested layouts (hub tab components that render their own
              DataPageLayout inside a hub's) demote to h2 — the outermost
              layout owns the page's single h1, mirroring the meta/back-link
              ownership above. Classes stay identical so visuals don't shift. */}
          {insideLayout ? (
            <h2 className="text-3xl sm:text-4xl font-display font-semibold tracking-[-1.28px] mb-2 flex items-center gap-3">
              <span className={resolvedAccent}>{icon}</span> {title}
            </h2>
          ) : (
            <h1 className="text-3xl sm:text-4xl font-display font-semibold tracking-[-1.28px] mb-2 flex items-center gap-3">
              <span className={resolvedAccent}>{icon}</span> {title}
            </h1>
          )}
          {description && <p className="text-muted max-w-2xl leading-relaxed">{description}</p>}
          {headerExtra && <div className="mt-4">{headerExtra}</div>}
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="rounded-xl border border-rose-300/70 dark:border-rose-800/60 bg-rose-50/60 dark:bg-rose-950/30 p-4 mb-6 flex items-center justify-between gap-3"
        >
          <div className="flex items-center gap-3">
            <AlertTriangle size={16} className="text-rose-600 dark:text-rose-400 flex-shrink-0" />
            <div>
              <p className="text-tool font-medium text-rose-800 dark:text-rose-200">Couldn&rsquo;t load this.</p>
              <p className="text-tool text-rose-700 dark:text-rose-300">{error}</p>
            </div>
          </div>
          {onRetry && (
            <button
              type="button"
              onClick={onRetry}
              className="flex items-center gap-1.5 px-3 py-1.5 text-meta font-mono text-rose-700 dark:text-rose-300 border border-rose-300/50 dark:border-rose-800/50 rounded-xl hover:bg-rose-100/50 dark:hover:bg-rose-900/20 transition-colors"
            >
              <RefreshCw size={12} /> Retry
            </button>
          )}
        </div>
      )}

      {loading ? (
        <div className="flex items-center justify-center py-16" role="status" aria-live="polite" aria-busy="true">
          <Loader2 size={24} className="animate-spin text-muted" aria-hidden="true" />
          <span className="sr-only">Loading…</span>
        </div>
      ) : empty ? (
        <EmptyState
          icon={emptyIcon}
          title={emptyMessage}
          size="md"
          className="rounded-xl border border-dashed border-line-2"
        />
      ) : (
        <DataPageLayoutContext value>
          <div className="animate-fade-in-up">{children}</div>
        </DataPageLayoutContext>
      )}
    </div>
  );
}
