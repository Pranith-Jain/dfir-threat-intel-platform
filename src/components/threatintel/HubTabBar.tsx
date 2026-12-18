/**
 * HubTabBar — the shared tab rail for the threat-intel category hubs.
 *
 * Design:
 *   - A horizontally scrollable pill rail (no page-wide scrollbar on narrow
 *     screens), with the active tab tinted in the threat-intel rose accent.
 *   - WAI-ARIA APG tabs keyboard pattern: roving tabindex, ArrowLeft/Right
 *     wrap, Home/End, automatic activation (panels are local components).
 *   - The active tab scrolls into view when deep-linked near the end.
 */
import { useEffect, useId, useRef, type JSX, type KeyboardEvent } from 'react';

export interface HubTabItem {
  id: string;
  label: string;
  desc?: string;
}

interface HubTabBarProps {
  tabs: ReadonlyArray<HubTabItem>;
  active: string;
  onChange: (id: string) => void;
  label: string;
}

export function HubTabBar({ tabs, active, onChange, label }: HubTabBarProps): JSX.Element {
  const baseId = useId();
  const refs = useRef<Record<string, HTMLButtonElement | null>>({});

  useEffect(() => {
    refs.current[active]?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
  }, [active]);

  function onKeyDown(e: KeyboardEvent<HTMLButtonElement>, index: number): void {
    const last = tabs.length - 1;
    let next = -1;
    if (e.key === 'ArrowRight') next = index === last ? 0 : index + 1;
    else if (e.key === 'ArrowLeft') next = index === 0 ? last : index - 1;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = last;
    else return;

    e.preventDefault();
    const target = tabs[next];
    if (!target) return;
    onChange(target.id);
    refs.current[target.id]?.focus();
  }

  return (
    <div className="overflow-x-auto overscroll-x-contain [scrollbar-width:none] [&::-webkit-scrollbar]:hidden">
      <div role="tablist" aria-label={label} aria-orientation="horizontal" className="flex min-w-max gap-1.5 p-2">
        {tabs.map((t, i) => {
          const selected = active === t.id;
          return (
            <button
              key={t.id}
              ref={(el) => {
                refs.current[t.id] = el;
              }}
              id={`${baseId}-tab-${t.id}`}
              type="button"
              role="tab"
              aria-selected={selected}
              aria-controls={`${baseId}-panel`}
              tabIndex={selected ? 0 : -1}
              title={t.desc}
              onClick={() => onChange(t.id)}
              onKeyDown={(e) => onKeyDown(e, i)}
              className={`group inline-flex shrink-0 items-center gap-1.5 rounded-lg border px-3 py-1.5 font-mono text-mini font-semibold uppercase tracking-wide transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-rose-500/60 ${
                selected
                  ? 'border-rose-500/60 bg-rose-500/10 text-rose-700 dark:border-rose-400/60 dark:text-rose-300'
                  : 'border-line-1 bg-surface-100/60 text-muted hover:border-rose-500/30 hover:text-heading'
              }`}
            >
              <span
                aria-hidden
                className={`h-1.5 w-1.5 shrink-0 rounded-full transition-colors ${
                  selected ? 'bg-rose-500' : 'bg-muted/40 group-hover:bg-rose-400/70'
                }`}
              />
              {t.label}
            </button>
          );
        })}
      </div>
    </div>
  );
}
