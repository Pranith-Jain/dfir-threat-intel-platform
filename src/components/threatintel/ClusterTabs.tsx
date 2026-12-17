import { Link, useLocation } from 'react-router-dom';
import type { JSX } from 'react';

export interface ClusterTab {
  label: string;
  to: string;
}

/** Every `?param=value` in the tab target must be present in the current URL. */
function searchMatches(want: URLSearchParams, have: URLSearchParams): boolean {
  for (const [key, value] of want) if (have.get(key) !== value) return false;
  return true;
}

/**
 * Route-based tab bar that unifies a cluster of related pages into one
 * "tabbed canonical" surface without merging their content - each tab is a
 * real URL, so deep links and per-page data/behavior are preserved. Drop it
 * into a page's `headerExtra` (DataPageLayout) so siblings share one nav.
 *
 * Active matching is exact on pathname and then resolved by specificity: when
 * two tabs share a pathname (`/hub` and `/hub?tab=groups`) only the most
 * specific matching tab highlights, so a query-pinned tab never lights up
 * alongside its parent.
 */
export function ClusterTabs({ tabs, ariaLabel = 'Section' }: { tabs: ClusterTab[]; ariaLabel?: string }): JSX.Element {
  const { pathname, search } = useLocation();
  const have = new URLSearchParams(search);
  const entries = tabs.map((tab) => {
    const [path, query = ''] = tab.to.split('?');
    const want = new URLSearchParams(query);
    const pathMatch = pathname === path;
    return {
      tab,
      matches: pathMatch && searchMatches(want, have),
      specificity: [...want.keys()].length,
    };
  });
  const best = Math.max(-1, ...entries.filter((e) => e.matches).map((e) => e.specificity));

  return (
    <nav className="-mb-px flex flex-wrap gap-1 border-b border-line-1" aria-label={ariaLabel}>
      {entries.map(({ tab, matches, specificity }) => {
        const active = matches && specificity === best;
        return (
          <Link
            key={tab.to}
            to={tab.to}
            aria-current={active ? 'page' : undefined}
            className={`border-b-2 px-3 py-2 font-mono text-tool font-semibold transition-colors ${
              active
                ? 'border-rose-600 text-rose-600 dark:border-rose-400 dark:text-rose-400'
                : 'border-transparent text-muted hover:text-heading'
            }`}
          >
            {tab.label}
          </Link>
        );
      })}
    </nav>
  );
}

/**
 * The ransomware-intel cluster. Every entry is a real URL; the Groups entry
 * pins the hub's groups view, and the hub itself owns the legacy internal
 * tabs (report / activity / map / ransomwhere / recovery).
 *
 * ransomware.live PRO  →  PRO API data (stats, groups, TTPs, YARA, IoCs, KQL)
 * Ransomware Hub        →  public-source data (overview … sources, legacy tools)
 */
// eslint-disable-next-line react-refresh/only-export-components
export const RANSOMWARE_TABS: ClusterTab[] = [
  { label: 'ransomware.live PRO', to: '/threatintel/ransomware-live' },
  { label: 'Ransomware Hub', to: '/threatintel/ransomware-hub' },
  { label: 'Groups', to: '/threatintel/ransomware-hub?tab=groups' },
  { label: 'Re-leaks', to: '/threatintel/darkweb/leaks' },
  { label: 'Onion Watch', to: '/threatintel/onion-watch' },
];
