import { useEffect, useState } from 'react';
import { sanitizeUrl } from '../../lib/sanitize-url';
import { useSearchParams } from 'react-router-dom';
import { DataPageLayout } from '../../components/DataPageLayout';
import { AiSummaryCard } from '../../components/intel/AiSummaryCard';
import { PostAnalysisButton } from '../../components/threatintel/PostAnalysisButton';
import { ExternalLink, Search, Users, Bug } from 'lucide-react';

interface MalpediaResult {
  ok: boolean;
  data?: Record<string, unknown>;
  error?: string;
  families?: Record<string, unknown>[];
  actors?: Record<string, unknown>[];
}

export default function MalpediaPage(): JSX.Element {
  const [searchParams, setSearchParams] = useSearchParams();
  const initial = searchParams.get('q') ?? '';
  const [query, setQuery] = useState(initial);
  const [mode, setMode] = useState<'actor' | 'family' | 'search'>('search');
  const [result, setResult] = useState<MalpediaResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (query) setSearchParams({ q: query }, { replace: true });
    else setSearchParams({}, { replace: true });
  }, [query, setSearchParams]);

  useEffect(() => {
    if (initial) search();
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const search = async () => {
    if (!query.trim()) return;
    setLoading(true);
    setError(null);
    setResult(null);

    const endpoint =
      mode === 'search'
        ? `/api/v1/malpedia/search?q=${encodeURIComponent(query.trim())}`
        : `/api/v1/malpedia/${mode}?q=${encodeURIComponent(query.trim())}`;

    try {
      const res = await fetch(endpoint);
      const data: MalpediaResult = await res.json();
      if (data.ok) setResult(data);
      else setError(data.error ?? 'not found');
    } catch (e: unknown) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  };

  const headerExtra = (
    <div>
      <p className="text-sm font-mono text-muted mb-5 max-w-3xl">
        Malware family attribution lookup powered by{' '}
        <a
          href="https://malpedia.caad.fkie.fraunhofer.de/"
          target="_blank"
          rel="noopener noreferrer"
          className="text-rose-600 dark:text-rose-400 hover:underline transition-colors"
        >
          Fraunhofer FKIE Malpedia
        </a>{' '}
        - search actors and malware families for descriptions, associated malware, and references.
      </p>
      <div className="surface-card p-5">
        <div className="flex gap-3 mb-4">
          {(['search', 'actor', 'family'] as const).map((m) => (
            <button
              key={m}
              type="button"
              onClick={() => setMode(m)}
              className={`px-3 py-1.5 rounded text-xs font-mono font-semibold transition-colors ${
                mode === m
                  ? 'bg-rose-600 text-white'
                  : 'bg-slate-100 dark:bg-surface-300 text-muted hover:bg-slate-200 dark:hover:bg-surface-300'
              }`}
            >
              {m === 'search' ? 'Search all' : m === 'actor' ? 'Actor lookup' : 'Family lookup'}
            </button>
          ))}
        </div>

        <div className="flex gap-2">
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && void search()}
            placeholder={
              mode === 'actor'
                ? 'Actor name (e.g. lazarus, apt28)'
                : mode === 'family'
                  ? 'Family name (e.g. cobalt strike, redline)'
                  : 'Search actors and families…'
            }
            className="flex-1 px-3 py-2 bg-surface-100 border border-line-1 rounded-xl font-mono text-sm text-heading placeholder:text-muted focus:outline-none focus:border-rose-500 dark:focus:border-rose-400"
          />
          <button
            type="button"
            onClick={() => void search()}
            disabled={loading || !query.trim()}
            className="px-4 py-2 bg-rose-600 dark:bg-rose-500 text-on-fill font-mono text-sm font-semibold rounded-xl disabled:opacity-30 hover:bg-rose-700 dark:hover:bg-rose-400"
          >
            <Search size={15} className="inline mr-1.5" />
            {loading ? '…' : 'Lookup'}
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <DataPageLayout
      backTo="/threatintel"
      icon={<Bug size={28} />}
      title="Malpedia"
      headerExtra={headerExtra}
      loading={loading}
      error={error}
      onRetry={() => void search()}
    >
      {/* Search results */}
      {result && mode === 'search' && (
        <div className="space-y-6">
          <AiSummaryCard
            surface="Malpedia Search"
            requireAdmin={false}
            autoFetch={false}
            items={[
              ...(result.actors ?? []).map((a) => ({
                title: String(a.actor_name ?? a.name ?? '?'),
                body: typeof a.description === 'string' ? a.description : '',
                source: 'Malpedia',
              })),
              ...(result.families ?? []).map((f) => ({
                title: String(f.family_name ?? f.common_name ?? '?'),
                body: typeof f.description === 'string' ? f.description : '',
                source: 'Malpedia',
              })),
            ].slice(0, 20)}
          />
          {result.actors && result.actors.length > 0 && (
            <section>
              <h2 className="font-display font-semibold text-base mb-3 inline-flex items-center gap-2">
                <Users size={16} className="text-rose-600" /> Actors ({result.actors.length})
              </h2>
              <div className="grid gap-2 sm:grid-cols-2">
                {result.actors.map((a) => {
                  const desc = typeof a.description === 'string' ? a.description : '';
                  return (
                    <div key={String(a.actor_name ?? a.name ?? '')} className="surface-card p-3">
                      <div className="flex items-start justify-between gap-2">
                        <div className="font-display font-semibold text-sm min-w-0">
                          {String(a.actor_name ?? a.name ?? '?')}
                        </div>
                        <PostAnalysisButton
                          compact
                          title={String(a.actor_name ?? a.name ?? '?')}
                          description={desc}
                          source="Malpedia"
                        />
                      </div>
                      {desc && <p className="text-mini font-mono text-muted mt-1 line-clamp-2">{desc.slice(0, 200)}</p>}
                    </div>
                  );
                })}
              </div>
            </section>
          )}
          {result.families && result.families.length > 0 && (
            <section>
              <h2 className="font-display font-semibold text-base mb-3 inline-flex items-center gap-2">
                <Bug size={16} className="text-rose-600" /> Families ({result.families.length})
              </h2>
              <div className="grid gap-2 sm:grid-cols-2">
                {result.families.map((f) => {
                  const desc = typeof f.description === 'string' ? f.description : '';
                  return (
                    <div key={String(f.family_name ?? f.common_name ?? '')} className="surface-card p-3">
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="font-display font-semibold text-sm">
                            {String(f.family_name ?? f.common_name ?? '?')}
                          </div>
                          {String(f.common_name) && String(f.common_name) !== String(f.family_name) && (
                            <p className="text-mini font-mono text-muted">aka {String(f.common_name)}</p>
                          )}
                        </div>
                        <PostAnalysisButton
                          compact
                          title={String(f.family_name ?? f.common_name ?? '?')}
                          description={desc}
                          source="Malpedia"
                        />
                      </div>
                      {desc && <p className="text-mini font-mono text-muted mt-1 line-clamp-2">{desc.slice(0, 200)}</p>}
                    </div>
                  );
                })}
              </div>
            </section>
          )}
          {(!result.actors || result.actors.length === 0) && (!result.families || result.families.length === 0) && (
            <p className="font-mono text-sm text-muted">No results found.</p>
          )}
        </div>
      )}

      {/* Actor / Family detail */}
      {result && mode !== 'search' && result.data && (
        <div className="surface-card p-5">
          <div className="flex items-center gap-3 mb-4">
            {mode === 'actor' ? (
              <Users size={20} className="text-rose-600" />
            ) : (
              <Bug size={20} className="text-rose-600" />
            )}
            <div className="min-w-0 flex-1">
              <h2 className="font-display font-bold text-xl">
                {String(
                  result.data.actor_name ?? result.data.family_name ?? result.data.common_name ?? 'Malpedia Entry'
                )}
              </h2>
              {typeof result.data.common_name === 'string' &&
                result.data.common_name !== String(result.data.family_name) && (
                  <p className="text-xs font-mono text-muted">aka {result.data.common_name}</p>
                )}
            </div>
            <PostAnalysisButton
              compact
              title={String(
                result.data.actor_name ?? result.data.family_name ?? result.data.common_name ?? 'Malpedia Entry'
              )}
              description={typeof result.data.description === 'string' ? result.data.description : ''}
              source="Malpedia"
            />
          </div>

          {typeof result.data.description === 'string' && (
            <p className="text-sm text-body leading-relaxed mb-4">{result.data.description}</p>
          )}

          {Array.isArray(result.data.associated_actors) && result.data.associated_actors.length > 0 && (
            <div className="mb-3">
              <h3 className="text-mini font-mono uppercase tracking-wider text-muted mb-1.5">Associated actors</h3>
              <div className="flex flex-wrap gap-1.5">
                {(result.data.associated_actors as string[]).map((a: string) => (
                  <span
                    key={a}
                    className="text-mini font-mono px-1.5 py-0.5 rounded border border-rose-500/30 bg-rose-500/5 text-rose-700 dark:text-rose-300"
                  >
                    {a}
                  </span>
                ))}
              </div>
            </div>
          )}

          {Array.isArray(result.data.references) && result.data.references.length > 0 && (
            <div className="mt-4">
              <h3 className="text-mini font-mono uppercase tracking-wider text-muted mb-1.5">References</h3>
              <ul className="space-y-1">
                {(result.data.references as string[]).slice(0, 20).map((ref: string) => (
                  <li key={ref}>
                    <a
                      href={sanitizeUrl(ref) || undefined}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-meta font-mono text-rose-600 dark:text-rose-400 hover:underline inline-flex items-center gap-1 break-all transition-colors"
                    >
                      {ref} <ExternalLink size={10} />
                    </a>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </DataPageLayout>
  );
}
