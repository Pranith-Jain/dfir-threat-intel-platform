import { memo } from 'react';

/**
 * Skeleton loading placeholder variants.
 */
type SkeletonVariant = 'text' | 'circular' | 'rectangular' | 'card';

interface SkeletonProps {
  /** Visual variant */
  variant?: SkeletonVariant;
  /** Width (CSS value) */
  width?: string;
  /** Height (CSS value) */
  height?: string;
  /** Number of lines for text variant */
  lines?: number;
  /** Additional CSS classes */
  className?: string;
  /** Accessible label for screen readers */
  label?: string;
}

// `bg-track` alone: it already resolves to --surface-300 in dark mode via the
// token channel, so the old `dark:bg-surface-300` was a second source of
// truth for the same value.
const BASE_SKELETON = 'animate-pulse bg-track';

const VARIANT_STYLES: Record<SkeletonVariant, string> = {
  text: 'rounded-sm',
  circular: 'rounded-full',
  rectangular: 'rounded-sm',
  card: 'rounded-card',
};

/**
 * Skeleton loading placeholder component.
 * Shows a pulsing placeholder while content is loading.
 *
 * @example
 * <Skeleton variant="text" lines={3} />
 * <Skeleton variant="circular" width="40px" height="40px" />
 * <Skeleton variant="card" height="200px" />
 */
const Skeleton = memo(function Skeleton({
  variant = 'text',
  width,
  height,
  lines = 1,
  className = '',
  label = 'Loading...',
}: SkeletonProps) {
  const baseStyle = `${BASE_SKELETON} ${VARIANT_STYLES[variant]} ${className}`;

  if (variant === 'text' && lines > 1) {
    return (
      <div className="space-y-2" role="status" aria-label={label} aria-live="polite">
        {Array.from({ length: lines }).map((_, i) => (
          <div
            key={i}
            className={`${baseStyle} h-4`}
            style={{
              width: i === lines - 1 ? '75%' : '100%',
              height: height ?? '1rem',
            }}
            aria-hidden="true"
          />
        ))}
        <span className="sr-only">{label}</span>
      </div>
    );
  }

  return (
    <div className={baseStyle} style={{ width, height }} role="status" aria-label={label} aria-live="polite">
      <span className="sr-only">{label}</span>
    </div>
  );
});

/**
 * Pre-built skeleton layouts for common patterns.
 */
export const SkeletonCard = memo(function SkeletonCard({ className = '' }: { className?: string }) {
  return (
    <div
      className={`rounded-card border border-line-1 p-4 space-y-3 ${className}`}
      role="status"
      aria-label="Loading card"
    >
      <Skeleton variant="text" width="40%" height="0.75rem" />
      <Skeleton variant="text" lines={2} />
      <div className="flex gap-2">
        <Skeleton variant="rectangular" width="60px" height="24px" />
        <Skeleton variant="rectangular" width="80px" height="24px" />
      </div>
      <span className="sr-only">Loading card content</span>
    </div>
  );
});
