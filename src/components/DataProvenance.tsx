/**
 * One trust strip for every mirrored / aggregated data surface.
 *
 * Shows where the rows came from, when the mirror was built, how stale it is,
 * whether the values are raw upstream claims or platform-derived analysis, and
 * an optional handling caveat (TLP). The goal is that a visitor never has to
 * guess whether a number on screen is an upstream assertion or our verdict.
 */
import { ExternalLink } from 'lucide-react';
import { LiveFreshnessPill, type FreshnessTone } from './LiveFreshnessPill';
import { relativeAgo } from '../lib/relativeTime';
import { sanitizeUrl } from '../lib/sanitize-url';

export type SourceKind = 'raw' | 'derived';

export interface DataProvenanceProps {
  /** Human-readable upstream name, e.g. "Cantina Intel". */
  source: string;
  /** Link to the upstream surface. */
  url?: string;
  /** Mirror build timestamp (ISO). Absent means freshness is unknown. */
  generatedAt?: string | null;
  /** Short factual note about what the mirror does and does not contain. */
  attribution?: string;
  /** Raw upstream values vs platform-derived analysis. Default: raw. */
  kind?: SourceKind;
  /** Optional handling marking, e.g. "TLP:CLEAR". */
  tlp?: string;
  /** Override the computed freshness tone. */
  tone?: FreshnessTone;
  className?: string;
}

/** Compact badge for use inside cards and table headers. */
export function SourceKindBadge({ kind, className = '' }: { kind: SourceKind; className?: string }): JSX.Element {
  const raw = kind === 'raw';
  return (
    <span
      title={
        raw
          ? 'Values are reported by the upstream source, not verified by this platform'
          : 'Derived by this platform from upstream data'
      }
      className={`shrink-0 rounded-control border px-1.5 py-0.5 font-mono text-[9px] ${
        raw
          ? 'border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300'
          : 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
      } ${className}`}
    >
      {raw ? 'upstream claim' : 'derived'}
    </span>
  );
}

function toneFor(generatedAt?: string | null): FreshnessTone {
  if (!generatedAt) return 'unknown';
  const t = Date.parse(generatedAt);
  if (!Number.isFinite(t)) return 'unknown';
  const hours = (Date.now() - t) / 3_600_000;
  if (hours < 0 || hours < 6) return 'fresh';
  if (hours < 24) return 'recent';
  if (hours < 168) return 'stale';
  return 'cold';
}

export function DataProvenance({
  source,
  url,
  generatedAt,
  attribution,
  kind = 'raw',
  tlp,
  tone,
  className = '',
}: DataProvenanceProps): JSX.Element {
  const computed = tone ?? toneFor(generatedAt);
  const ago = generatedAt ? relativeAgo(generatedAt) : undefined;
  return (
    <div className={`flex flex-wrap items-center gap-x-2 gap-y-1 text-micro text-muted ${className}`}>
      <LiveFreshnessPill tone={computed} ago={ago} />
      <SourceKindBadge kind={kind} />
      {tlp && (
        <span
          title="Traffic Light Protocol marking from upstream"
          className="rounded-control border border-line-1 px-1.5 py-0.5 font-mono text-[9px]"
        >
          {tlp}
        </span>
      )}
      {url ? (
        <a
          href={sanitizeUrl(url) ?? '#'}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-1 text-accent-text hover:underline"
        >
          source: {source} <ExternalLink className="h-3 w-3" />
        </a>
      ) : (
        <span>source: {source}</span>
      )}
      {attribution && <p className="w-full text-micro leading-relaxed text-muted">{attribution}</p>}
    </div>
  );
}

export default DataProvenance;
