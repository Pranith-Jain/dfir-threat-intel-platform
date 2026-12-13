import { useEffect, useMemo, useState } from 'react';
import { sanitizeUrl } from '../../lib/sanitize-url';
import { Link, useSearchParams } from 'react-router-dom';
import { BackLink } from '../../components/BackLink';
import { ExternalLink, Search, Layers, Lock, Star } from 'lucide-react';
import { Github } from '../../components/brand-icons';
import {
  TOOLS,
  CATEGORY_LABELS,
  CATEGORY_BLURB,
  PRICING_LABELS,
  type Category,
  type Pricing,
} from '../../data/dfir/secops-catalog';

const ALL_CATEGORIES = Object.keys(CATEGORY_LABELS) as Category[];
const ALL_PRICING: Pricing[] = ['open-source', 'free', 'freemium', 'paid'];

const CATEGORY_PILL: Record<Category, string> = {
  osint: 'border-cyan-500/40 bg-cyan-500/10 text-sky-700 dark:text-sky-300',
  dfir: 'border-rose-500/40 bg-rose-500/10 text-rose-700 dark:text-rose-300',
  'threat-intel': 'border-violet-500/40 bg-violet-500/10 text-violet-700 dark:text-violet-300',
  'ai-security': 'border-fuchsia-500/40 bg-fuchsia-500/10 text-fuchsia-700 dark:text-fuchsia-300',
  'malware-analysis': 'border-orange-500/40 bg-orange-500/10 text-orange-700 dark:text-orange-300',
  vulnerability: 'border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300',
  'data-security': 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
  'detection-engineering': 'border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300',
  'email-security': 'border-indigo-500/40 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300',
  'network-security': 'border-teal-500/40 bg-teal-500/10 text-teal-700 dark:text-teal-300',
  'cloud-security': 'border-brand-500/40 bg-brand-500/10 text-brand-700 dark:text-brand-300',
  appsec: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
  'secrets-iam': 'border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300',
  'pentest-redteam': 'border-rose-500/40 bg-rose-500/10 text-rose-700 dark:text-rose-300',
};

const PRICING_PILL: Record<Pricing, string> = {
  'open-source': 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
  free: 'border-cyan-500/40 bg-cyan-500/10 text-sky-700 dark:text-sky-300',
  freemium: 'border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300',
  paid: 'border-rose-500/40 bg-rose-500/10 text-rose-700 dark:text-rose-300',
};

export default function SecopsCatalog(): JSX.Element {
  const [searchParams, setSearchParams] = useSearchParams();
  const [query, setQuery] = useState(searchParams.get('q') ?? '');
  const initialCats = (searchParams.get('cat')?.split(',').filter(Boolean) ?? []) as Category[];
  const initialPricing = (searchParams.get('price')?.split(',').filter(Boolean) ?? []) as Pricing[];
  const [activeCats, setActiveCats] = useState<Set<Category>>(new Set(initialCats));
  const [activePricing, setActivePricing] = useState<Set<Pricing>>(new Set(initialPricing));

  // Sync filters → URL so a curated view is shareable.
  useEffect(() => {
    setSearchParams(
      (prev) => {
        const out = new URLSearchParams(prev);
        if (query.trim()) out.set('q', query.trim());
        else out.delete('q');
        if (activeCats.size > 0) out.set('cat', [...activeCats].join(','));
        else out.delete('cat');
        if (activePricing.size > 0) out.set('price', [...activePricing].join(','));
        else out.delete('price');
        return out;
      },
      { replace: true }
    );
  }, [query, activeCats, activePricing, setSearchParams]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return TOOLS.filter((t) => {
      if (activeCats.size > 0 && !t.categories.some((c) => activeCats.has(c))) return false;
      if (activePricing.size > 0 && !activePricing.has(t.pricing)) return false;
      if (!q) return true;
      const hay = `${t.name} ${t.description} ${t.categories.join(' ')} ${t.badge ?? ''}`.toLowerCase();
      return q
        .split(/\s+/)
        .filter(Boolean)
        .every((tok) => hay.includes(tok));
    });
  }, [query, activeCats, activePricing]);

  // Counts per category among the *currently filtered* set so the user
  // sees the impact of pricing/search filters reflected in pill counts.
  const catCounts = useMemo(() => {
    const map = new Map<Category, number>();
    for (const t of filtered) for (const c of t.categories) map.set(c, (map.get(c) ?? 0) + 1);
    return map;
  }, [filtered]);

  const toggleCat = (c: Category) =>
    setActiveCats((prev) => {
      const next = new Set(prev);
      if (next.has(c)) next.delete(c);
      else next.add(c);
      return next;
    });

  const togglePricing = (p: Pricing) =>
    setActivePricing((prev) => {
      const next = new Set(prev);
      if (next.has(p)) next.delete(p);
      else next.add(p);
      return next;
    });

  const clearAll = () => {
    setQuery('');
    setActiveCats(new Set());
    setActivePricing(new Set());
  };

  return (
    <div className="max-w-6xl mx-auto px-4 sm:px-8 py-12 text-heading">
      <BackLink
        to="/threatintel"
        className="inline-flex items-center gap-2 text-sm text-muted hover:text-brand-600 dark:hover:text-brand-400 mb-8 font-mono"
      >
        back
      </BackLink>

      <div className="animate-fade-in-up">
        <h1 className="text-3xl sm:text-4xl font-display font-semibold mb-2 flex items-center gap-3">
          <Layers size={28} className="text-brand-600 dark:text-brand-400" /> SecOps Tools Catalog
        </h1>
        <p className="text-muted mb-2 max-w-3xl leading-relaxed">
          {TOOLS.length} hand-picked tools across {ALL_CATEGORIES.length} SecOps categories. Quality &gt; quantity -
          every entry has a clear primary use-case and an honest pricing tag.
        </p>
        <p className="text-xs text-muted font-mono mb-8">
          OSINT-only directory with deeper recon coverage:{' '}
          <Link to="/threatintel/osint/framework" className="text-brand-600 dark:text-brand-400 hover:underline">
            OSINT Framework
          </Link>
          . Tools that work end-to-end inside this portfolio:{' '}
          <BackLink to="/threatintel" className="text-brand-600 dark:text-brand-400 hover:underline">
            /dfir tile grid
          </BackLink>
          . Paid services are listed for landscape awareness - they're not proxied or invoked on your behalf.
        </p>
      </div>

      {/* Search + summary */}
      <section className="surface-card p-4 mb-6">
        <div className="relative">
          <Search size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted" aria-hidden="true" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search name, description, category - e.g. 'sigma', 'github', 'open-source dfir'"
            className="w-full pl-9 pr-4 py-2.5 bg-surface-200 border border-line-1 rounded font-mono text-sm focus:outline-none focus:border-brand-500 dark:focus:border-brand-400"
            aria-label="Search SecOps tools"
          />
        </div>

        {/* Pricing toggles */}
        <div className="flex flex-wrap items-center gap-1.5 mt-3">
          <span className="text-mini font-mono text-muted mr-1">pricing:</span>
          {ALL_PRICING.map((p) => {
            const active = activePricing.has(p);
            return (
              <button
                key={p}
                type="button"
                onClick={() => togglePricing(p)}
                className={`text-mini font-mono px-2 py-1 rounded border ${active ? PRICING_PILL[p] : 'border-slate-300 dark:border-line-1 text-slate-500'}`}
              >
                {p === 'paid' && <Lock size={9} className="inline mr-0.5" />}
                {PRICING_LABELS[p]}
              </button>
            );
          })}
          {(query || activeCats.size > 0 || activePricing.size > 0) && (
            <button
              type="button"
              onClick={clearAll}
              className="sm:ml-auto text-mini font-mono text-brand-600 dark:text-brand-400 hover:underline transition-colors"
            >
              clear filters
            </button>
          )}
        </div>
      </section>

      {/* Category pills */}
      <section className="surface-card p-4 mb-6">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-mini font-mono text-muted mr-1">categories:</span>
          {ALL_CATEGORIES.map((c) => {
            const count = catCounts.get(c) ?? 0;
            const active = activeCats.has(c);
            const cls = active ? CATEGORY_PILL[c] : 'border-slate-300 dark:border-line-1 text-slate-500';
            return (
              <button
                key={c}
                type="button"
                onClick={() => toggleCat(c)}
                className={`text-mini font-mono px-2 py-1 rounded border ${cls} ${count === 0 ? 'opacity-30' : ''}`}
                title={CATEGORY_BLURB[c]}
                disabled={count === 0 && !active}
              >
                {CATEGORY_LABELS[c]} <span className="opacity-70">· {count}</span>
              </button>
            );
          })}
        </div>
      </section>

      <p className="text-mini font-mono text-muted mb-4">
        Showing {filtered.length} of {TOOLS.length}
      </p>

      {/* Cards */}
      <ul className="grid gap-3 md:grid-cols-2">
        {filtered.map((t) => (
          <li key={t.id} className="surface-card p-4">
            <div className="flex items-baseline justify-between gap-2 mb-1.5">
              <a
                href={sanitizeUrl(t.url) || undefined}
                target="_blank"
                rel="noopener noreferrer"
                className="font-display font-semibold text-base text-heading hover:text-brand-600 dark:hover:text-brand-400 inline-flex items-center gap-1 transition-colors"
              >
                {t.name} <ExternalLink size={12} className="opacity-60" />
              </a>
              <span
                className={`text-micro font-mono uppercase tracking-wider px-1.5 py-0.5 rounded border shrink-0 ${PRICING_PILL[t.pricing]}`}
              >
                {t.pricing === 'paid' && <Lock size={9} className="inline mr-0.5" />}
                {PRICING_LABELS[t.pricing]}
              </span>
            </div>
            {t.badge && (
              <div className="mb-1.5">
                <span className="text-micro font-mono uppercase tracking-wider px-1.5 py-0.5 rounded bg-brand-500/10 text-brand-700 dark:text-brand-300 border border-brand-500/30 inline-flex items-center gap-1">
                  <Star size={9} /> {t.badge}
                </span>
              </div>
            )}
            <p className="text-meta font-mono text-muted leading-relaxed mb-2">{t.description}</p>
            <div className="flex flex-wrap items-center gap-1.5">
              {t.categories.map((c) => (
                <button
                  key={c}
                  type="button"
                  onClick={() => toggleCat(c)}
                  className={`text-micro font-mono uppercase tracking-wider px-1.5 py-0.5 rounded border ${CATEGORY_PILL[c]}`}
                  title={`Filter by ${CATEGORY_LABELS[c]}`}
                >
                  {CATEGORY_LABELS[c]}
                </button>
              ))}
              {t.source_url && (
                <a
                  href={sanitizeUrl(t.source_url) || undefined}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="sm:ml-auto inline-flex items-center gap-1 text-micro font-mono text-muted hover:text-brand-600 dark:hover:text-brand-400 transition-colors"
                  title="Source repository"
                >
                  <Github size={10} /> source
                </a>
              )}
            </div>
          </li>
        ))}
      </ul>

      {filtered.length === 0 && (
        <p className="text-sm font-mono text-muted mt-6">
          Nothing matches the current filters.{' '}
          <button onClick={clearAll} className="underline text-brand-600 dark:text-brand-400">
            Clear all
          </button>
          ?
        </p>
      )}
    </div>
  );
}
