import { useId, type ReactNode } from 'react';

interface Tab {
  id: string;
  label: string;
  count?: number;
  disabled?: boolean;
}

export interface TabsProps {
  tabs: Tab[];
  active: string;
  onChange: (id: string) => void;
  /** Panel content. Pass a render function to supply per-tab content
   *  (called with the active tab id); a plain node renders in every panel. */
  children?: ReactNode | ((activeTab: string) => ReactNode);
  className?: string;
  tabListClassName?: string;
  panelClassName?: string;
  variant?: 'underline' | 'pills';
}

export function Tabs({
  tabs,
  active,
  onChange,
  children,
  className = '',
  tabListClassName = '',
  panelClassName = '',
  variant = 'pills',
}: TabsProps) {
  const baseId = useId();

  /**
   * WAI-ARIA APG tablist keyboard behaviour.
   *
   * Previously this only handled ArrowLeft/Right and bailed at the ends, so
   * the first and last tabs were keyboard dead stops. The APG specifies
   * wrap-around plus optional Home/End; both are cheap here because panels
   * are plain render output, so activation on focus is instant (automatic
   * activation is the recommended mode when panels need no fetch).
   */
  function handleKeyDown(e: React.KeyboardEvent, currentIdx: number) {
    const last = tabs.length - 1;
    let nextIdx = -1;
    if (e.key === 'ArrowRight') nextIdx = currentIdx === last ? 0 : currentIdx + 1;
    else if (e.key === 'ArrowLeft') nextIdx = currentIdx === 0 ? last : currentIdx - 1;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = last;
    else return;

    e.preventDefault();
    // Walk forward past disabled tabs instead of landing on a dead stop.
    let probe = nextIdx;
    for (let i = 0; i < tabs.length && tabs[probe]?.disabled; i += 1) {
      probe = probe === last ? 0 : probe + 1;
    }
    const next = tabs[probe];
    if (!next || next.disabled) return;
    onChange(next.id);
    document.getElementById(`${baseId}-tab-${next.id}`)?.focus();
  }

  return (
    <div className={className}>
      <div
        role="tablist"
        aria-orientation="horizontal"
        className={
          variant === 'underline'
            ? `flex flex-wrap gap-1 border-b border-line-1 ${tabListClassName}`
            : `flex flex-wrap gap-1.5 ${tabListClassName}`
        }
      >
        {tabs.map((tab, i) => {
          const isActive = active === tab.id;
          return (
            <button
              key={tab.id}
              id={`${baseId}-tab-${tab.id}`}
              type="button"
              role="tab"
              aria-selected={isActive}
              aria-controls={`${baseId}-panel-${tab.id}`}
              disabled={tab.disabled}
              tabIndex={isActive ? 0 : -1}
              onClick={() => {
                if (!tab.disabled) onChange(tab.id);
              }}
              onKeyDown={(e) => handleKeyDown(e, i)}
              className={
                variant === 'underline'
                  ? `px-4 py-2 text-tool font-medium border-b-2 -mb-px transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 focus-visible:ring-inset ${
                      isActive
                        ? 'border-slate-900 text-slate-900 dark:border-white dark:text-white'
                        : 'border-transparent text-slate-500 hover:text-slate-700 dark:hover:text-slate-300'
                    } ${tab.disabled ? 'opacity-40 cursor-not-allowed' : 'cursor-pointer'}`
                  : `px-3 py-1.5 rounded text-meta font-mono border transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 ${
                      isActive
                        ? 'border-brand-500/60 bg-brand-500/10 text-brand-600 dark:text-brand-400'
                        : tab.disabled
                          ? 'border-line-1 text-slate-300 dark:text-muted cursor-not-allowed'
                          : 'border-line-1 text-muted hover:border-brand-500/30'
                    }`
              }
            >
              {tab.label}
              {tab.count !== undefined && <span className="ml-1.5 text-micro opacity-60">{tab.count}</span>}
            </button>
          );
        })}
      </div>
      {tabs.map((tab) => (
        <div
          key={tab.id}
          id={`${baseId}-panel-${tab.id}`}
          role="tabpanel"
          aria-labelledby={`${baseId}-tab-${tab.id}`}
          hidden={active !== tab.id}
          tabIndex={0}
          className={`focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 focus-visible:ring-inset ${panelClassName}`}
        >
          {active === tab.id && (typeof children === 'function' ? children(tab.id) : children)}
        </div>
      ))}
    </div>
  );
}
