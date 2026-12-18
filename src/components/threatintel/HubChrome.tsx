/**
 * HubChrome — shared navigation chrome for the threat-intel hubs.
 *
 * Combines:
 *   - a context row with a hub switcher (jump to any other hub) and a link
 *     to the filtered catalog for the current hub;
 *   - a sticky tab rail (see HubTabBar) with a section filter when the hub
 *     has more than 10 sections;
 *   - an active-section description card.
 *
 * The current hub is resolved from the route via `getPageByPath`, so every
 * registered hub page gets the chrome without extra wiring.
 */
import { useMemo, useState, type JSX } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { ArrowRight, LayoutGrid, Search, X } from 'lucide-react';
import { HUB_META, getPageByPath } from '../../data/threatintel-hubs';
import { HubTabBar, type HubTabItem } from './HubTabBar';

interface HubChromeProps {
  tabs: ReadonlyArray<HubTabItem & { desc: string }>;
  active: string;
  onChange: (id: string) => void;
  label: string;
}

export function HubChrome({ tabs, active, onChange, label }: HubChromeProps): JSX.Element {
  const { pathname } = useLocation();
  const navigate = useNavigate();
  const hub = getPageByPath(pathname)?.hub;
  const [filter, setFilter] = useState('');
  const showFilter = tabs.length > 10;
  const q = filter.trim().toLowerCase();
  const visible = useMemo(
    () =>
      q ? tabs.filter((t) => t.label.toLowerCase().includes(q) || (t.desc ?? '').toLowerCase().includes(q)) : tabs,
    [tabs, q]
  );
  const current = tabs.find((t) => t.id === active) ?? tabs[0];

  return (
    <>
      {hub && (
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 font-mono text-micro uppercase tracking-wider text-muted">
            <span className="text-rose-600 dark:text-rose-400">{hub.label}</span>
            {hub.pages.length > 1 && <span>· {hub.pages.length} pages in catalog</span>}
          </div>
          <div className="flex items-center gap-3">
            <select
              value={hub.id}
              onChange={(e) => {
                const next = HUB_META.find((h) => h.id === e.target.value);
                if (next?.pages[0]) navigate(next.pages[0].path);
              }}
              aria-label="Switch hub"
              className="rounded-lg border border-line-1 bg-surface-100 px-2 py-1 font-mono text-micro text-body focus:border-rose-500/60 focus:outline-none focus-visible:ring-2 focus-visible:ring-rose-500/40"
            >
              {HUB_META.map((h) => (
                <option key={h.id} value={h.id}>
                  {h.label}
                </option>
              ))}
            </select>
            <Link
              to={`/threatintel/catalog?cat=${hub.id}`}
              className="group inline-flex items-center gap-1 font-mono text-micro text-muted transition-colors hover:text-heading"
            >
              Catalog
              <ArrowRight size={11} aria-hidden className="transition-transform group-hover:translate-x-0.5" />
            </Link>
          </div>
        </div>
      )}

      <section className="sticky top-0 z-30 mb-4 rounded-xl border border-line-1 bg-surface-100/95 backdrop-blur">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line-1 px-4 py-2">
          <span className="inline-flex items-center gap-1.5 font-mono text-micro font-semibold uppercase tracking-wider text-muted">
            <LayoutGrid size={12} aria-hidden />{' '}
            {q ? `${visible.length} of ${tabs.length} sections` : `${tabs.length} sections`}
          </span>
          <div className="flex items-center gap-3">
            {showFilter && (
              <div className="relative">
                <Search
                  size={12}
                  aria-hidden
                  className="pointer-events-none absolute left-2 top-1/2 -translate-y-1/2 text-muted"
                />
                <input
                  type="text"
                  value={filter}
                  onChange={(e) => setFilter(e.target.value)}
                  placeholder="Filter sections…"
                  aria-label={`Filter ${label} sections`}
                  className="w-36 rounded-md border border-line-1 bg-surface-200 py-1 pl-7 pr-6 font-mono text-mini text-heading placeholder:text-muted focus:border-rose-500/60 focus:outline-none focus-visible:ring-2 focus-visible:ring-rose-500/40 sm:w-44"
                />
                {filter && (
                  <button
                    type="button"
                    onClick={() => setFilter('')}
                    aria-label="Clear section filter"
                    className="absolute right-1.5 top-1/2 -translate-y-1/2 rounded p-0.5 text-muted hover:text-heading"
                  >
                    <X size={11} />
                  </button>
                )}
              </div>
            )}
            <span className="hidden font-mono text-micro text-muted lg:inline">← → to move</span>
          </div>
        </div>
        {visible.length > 0 ? (
          <HubTabBar tabs={visible} active={active} onChange={onChange} label={label} />
        ) : (
          <p className="px-4 py-3 text-xs text-muted">No sections match &ldquo;{filter.trim()}&rdquo;.</p>
        )}
      </section>

      {current && (
        <div className="mb-5 flex items-start gap-3 rounded-xl border border-rose-500/20 bg-rose-500/[0.04] px-4 py-3">
          <span className="mt-0.5 shrink-0 rounded bg-rose-500/10 px-1.5 py-0.5 font-mono text-micro font-bold uppercase tracking-wider text-rose-700 dark:text-rose-300">
            {current.label}
          </span>
          <p className="text-xs leading-relaxed text-body">{current.desc}</p>
        </div>
      )}
    </>
  );
}
