import { Link, NavLink, useLocation } from 'react-router-dom';
import { ExternalLink } from 'lucide-react';

/** Shared sub-navigation for the five replicated CyberView surfaces.
 * When embedded (`bare`) every link targets the single Unified Globe page's
 * `?module=cyberview&view=` query instead of a legacy standalone route. */
const CYBERVIEW_LINKS = [
  { id: 'map', to: '/threatintel/cyberview', label: 'Map', end: true },
  { id: 'vulnerabilities', to: '/threatintel/cyberview/vulnerabilities', label: 'Vulnerabilities' },
  { id: 'archive', to: '/threatintel/cyberview/archive', label: 'Archive' },
  { id: 'trends', to: '/threatintel/cyberview/trends', label: 'Trends' },
  { id: 'exercise', to: '/threatintel/cyberview/tabletop', label: 'Exercise' },
] as const;

export function CyberViewNav({ bare = false }: { bare?: boolean } = {}): JSX.Element {
  const location = useLocation();
  const activeView = new URLSearchParams(location.search).get('view') || 'map';
  return (
    <nav aria-label="CyberView sections" className="mb-5 flex flex-wrap items-center gap-1 border-b border-line-1 pb-2">
      {CYBERVIEW_LINKS.map((link) => {
        // All CyberView surfaces are now one unified globe. Keep the nav
        // component usable but point every link at the single page.
        const to = '/threatintel/globe';
        return (
          <NavLink
            key={link.id}
            to={to}
            end={!bare && 'end' in link ? link.end : false}
            className={() =>
              `rounded px-3 py-1.5 font-mono text-sm font-semibold transition-colors ${
                (bare ? activeView === link.id : location.pathname === link.to)
                  ? 'bg-brand-600 text-on-fill'
                  : 'text-muted hover:bg-wash hover:text-heading'
              }`
            }
          >
            {link.label}
          </NavLink>
        );
      })}
      {bare ? (
        <Link
          to="/threatintel/globe?module=unified"
          className="ml-auto rounded px-3 py-1.5 font-mono text-xs text-cyan-600 dark:text-cyan-300 hover:bg-wash"
        >
          Unified Globe ↗
        </Link>
      ) : (
        <Link
          to="/threatintel/globe?module=cyberview"
          className="ml-auto rounded px-3 py-1.5 font-mono text-xs text-cyan-600 dark:text-cyan-300 hover:bg-wash"
        >
          Unified Globe ↗
        </Link>
      )}
      <a
        href="https://cyberview.tools"
        target="_blank"
        rel="noopener noreferrer"
        className="inline-flex items-center gap-1 font-mono text-xs text-muted hover:text-accent-text"
      >
        Original CyberView <ExternalLink size={12} aria-hidden="true" />
      </a>
    </nav>
  );
}
