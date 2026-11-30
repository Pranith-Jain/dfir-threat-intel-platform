import { Archive } from 'lucide-react';

/**
 * Honest staleness banner for mirrors whose upstream is offline or blocked.
 * The data stays browsable, but the page stops implying it is live: no refresh
 * button should promise an update that cannot happen.
 */
export function ArchivedMirrorNotice({
  mirroredAt,
  reason,
  alternatives,
}: {
  mirroredAt: string;
  reason: string;
  alternatives: Array<{ href: string; label: string }>;
}): JSX.Element {
  return (
    <div className="mb-5 rounded-card border border-amber-500/30 bg-amber-500/5 p-4">
      <div className="flex items-start gap-2">
        <Archive size={16} className="mt-0.5 shrink-0 text-amber-600 dark:text-amber-400" />
        <div>
          <p className="text-sm font-semibold text-amber-800 dark:text-amber-200">Archived snapshot, not a live feed</p>
          <p className="mt-1 text-sm text-muted">
            Mirrored {mirroredAt}. {reason}
          </p>
          <p className="mt-2 text-sm text-muted">Active alternatives already on this platform:</p>
          <div className="mt-1.5 flex flex-wrap gap-2">
            {alternatives.map((a) => (
              <a
                key={a.href}
                href={a.href}
                className="rounded-control border border-line-1 px-2.5 py-1 text-xs text-accent-text hover:border-amber-400"
              >
                {a.label} ↗
              </a>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
