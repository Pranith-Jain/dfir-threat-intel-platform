import type { ReactNode, MouseEvent } from 'react';
import { Loader2 } from 'lucide-react';

type ButtonVariant = 'primary' | 'primary-brand' | 'secondary' | 'ghost' | 'danger' | 'danger-secondary';
type ButtonSize = 'xs' | 'sm' | 'md' | 'lg' | 'xl';

export interface ButtonProps {
  variant?: ButtonVariant;
  size?: ButtonSize;
  loading?: boolean;
  icon?: ReactNode;
  iconPosition?: 'left' | 'right';
  fullWidth?: boolean;
  className?: string;
  children?: ReactNode;
  href?: string;
  disabled?: boolean;
  type?: 'button' | 'submit' | 'reset';
  onClick?: (e: MouseEvent<HTMLButtonElement | HTMLAnchorElement>) => void;
}

// Geist component tokens: primary = solid gray-1000 with white label
// (the single most important action on a view); secondary = surface
// fill with a translucent gray-alpha-400 border; tertiary = transparent
// with gray-1000 text. The portfolio app overrides primary to brand-blue
// (the only place we use the accent for an action) by passing
// variant="primary" tone="brand" - see Button() below.
const VARIANT: Record<ButtonVariant, string> = {
  // Default: Geist-style gray-1000 fill (the "one important action" rule).
  primary:
    'bg-slate-900 text-white hover:bg-slate-800 dark:bg-white dark:text-slate-900 dark:hover:bg-slate-100 disabled:bg-slate-200 disabled:text-slate-500 dark:disabled:bg-surface-300 dark:disabled:text-slate-500 disabled:cursor-not-allowed',
  // Brand variant: only when the action is the literal "primary" of an
  // in-app surface (DFIR tool open, IOC check). Pass via className if
  // the caller wants brand blue; we keep the default neutral so the
  // portfolio landing chrome doesn't shout. `text-on-fill` (not
  // `text-white`) because --ink-heading's dark value is a blue-tinted
  // near-white that goes muddy on brand-600; the fill sets the contrast,
  // so the ink must not flip with the theme. See DESIGN.md.
  'primary-brand':
    'bg-brand-600 text-on-fill hover:bg-brand-500 dark:bg-brand-500 dark:hover:bg-brand-400 disabled:opacity-40 disabled:cursor-not-allowed',
  // Geist secondary: background-100 fill, translucent gray-alpha-400
  // border. Hover steps the border to gray-alpha-500 and the fill to
  // gray-alpha-100 (so the "100 → 200 → 300" intent is honoured).
  secondary:
    'bg-white text-slate-900 border border-black/15 hover:bg-black/5 hover:border-black/25 dark:bg-transparent dark:text-slate-100 dark:border-white/10 dark:hover:bg-white/5 dark:hover:border-white/20 disabled:opacity-50 disabled:cursor-not-allowed',
  ghost:
    'bg-transparent text-slate-700 hover:bg-black/5 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-white/5 dark:hover:text-white disabled:opacity-40 disabled:cursor-not-allowed',
  danger:
    'bg-rose-700 text-on-fill hover:bg-rose-800 dark:bg-rose-700 dark:hover:bg-rose-800 disabled:opacity-50 disabled:cursor-not-allowed',
  'danger-secondary':
    'bg-white text-rose-700 border border-black/15 hover:bg-rose-50 hover:border-rose-300 dark:bg-transparent dark:text-rose-400 dark:border-white/10 dark:hover:bg-rose-500/10 dark:hover:border-rose-500/30 disabled:opacity-50 disabled:cursor-not-allowed',
};

// Geist button sizes: sm 32, md 40, lg 48. Added xs (28) for tight
// data-tile chrome and xl (52) for the Contact CTA. Padding mirrors
// the spec: 0 6 / 0 10 / 0 14 / 0 16.
const SIZE: Record<ButtonSize, string> = {
  xs: 'h-7 px-1.5 text-tool font-medium',
  sm: 'h-8 px-2.5 text-tool font-medium',
  md: 'h-10 px-3 text-tool font-medium',
  lg: 'h-12 px-4 text-base font-medium',
  xl: 'h-[52px] px-5 text-base font-medium',
};

export function Button({
  variant = 'primary',
  size = 'sm',
  loading = false,
  icon,
  iconPosition = 'left',
  fullWidth = false,
  className = '',
  children,
  href,
  disabled,
  type = 'button',
  onClick,
}: ButtonProps) {
  const classes = [
    // Shared control vocabulary: 6px (`--radius-control`) matches
    // Input/Select/Textarea, so a button sitting next to a field in the
    // same row no longer reads as a different component. It was 4px
    // (`rounded`) before, which put an 8px gap between the button and the
    // 12px input it sits beside.
    'inline-flex items-center justify-center gap-2 rounded-control font-sans transition-colors',
    // Visible keyboard focus ring. Uses `--color-focus-ring` rather than a
    // hardcoded brand step: brand-400 only reaches 2.88:1 on --surface-300,
    // so a fixed brand step fails SC 1.4.11 wherever the ring lands on the
    // highest-elevation surface. The channel flips the step per mode.
    'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring focus-visible:ring-offset-2 focus-visible:ring-offset-white dark:focus-visible:ring-offset-slate-950',
    VARIANT[variant],
    SIZE[size],
    fullWidth ? 'w-full' : '',
    className,
  ]
    .filter(Boolean)
    .join(' ');

  const isDisabled = disabled || loading;

  if (href) {
    // External-link safety: any http(s) URL that isn't same-origin opens
    // in a new tab with rel=noopener+noreferrer to prevent the linked
    // page from gaining access to window.opener (a phishing foothold)
    // and to keep referrer headers from leaking. Internal links keep
    // same-tab navigation so the back button works.
    const isExternal =
      /^https?:\/\//i.test(href) &&
      (typeof window === 'undefined' || new URL(href, window.location.href).origin !== window.location.origin);
    const linkProps = isExternal ? { target: '_blank' as const, rel: 'noopener noreferrer' } : {};
    return (
      <a
        href={href}
        className={classes}
        onClick={isDisabled ? undefined : onClick}
        aria-disabled={isDisabled || undefined}
        tabIndex={isDisabled ? -1 : undefined}
        {...linkProps}
      >
        {loading && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}
        {!loading && icon && iconPosition === 'left' && <span aria-hidden="true">{icon}</span>}
        {children && <span>{children}</span>}
        {!loading && icon && iconPosition === 'right' && <span aria-hidden="true">{icon}</span>}
      </a>
    );
  }

  return (
    <button
      type={type}
      disabled={isDisabled}
      className={classes}
      onClick={isDisabled ? undefined : onClick}
      aria-busy={loading || undefined}
    >
      {loading && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}
      {!loading && icon && iconPosition === 'left' && <span aria-hidden="true">{icon}</span>}
      {children && <span>{children}</span>}
      {!loading && icon && iconPosition === 'right' && <span aria-hidden="true">{icon}</span>}
    </button>
  );
}
