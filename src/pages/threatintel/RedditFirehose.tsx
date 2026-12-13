import { useEffect, useMemo, useState } from 'react';
import { useDebounce } from '../../hooks/useDebounce';
import { sanitizeUrl } from '../../lib/sanitize-url';
import { relativeAgo as shortRel } from '../../lib/relativeTime';
import { useSearchParams } from 'react-router-dom';
import { DataPageLayout } from '../../components/DataPageLayout';
import { ExternalLink, MessageSquare, RefreshCw, Search, Sparkles } from 'lucide-react';
import { useLastVisit, isNewSince } from '../../hooks';
import { DataState } from '../../components/DataState';
import { AiSummaryCard } from '../../components/intel/AiSummaryCard';
import { PostAnalysisButton } from '../../components/threatintel/PostAnalysisButton';
import { usePostSummaries } from '../../components/intel/usePostSummaries';
import { PostSummary } from '../../components/intel/PostSummary';
import { FeedAggregateCard } from '../../components/intel/FeedAggregateCard';

interface RedditFeedItem {
  sub: string;
  sub_label: string;
  sub_topic: 'news' | 'research' | 'red-team' | 'blue-team' | 'osint' | 'malware' | 'help' | 'scams';
  sub_blurb: string;
  title: string;
  link: string;
  pub_date: string;
  text: string;
  author: string;
  score?: number;
  num_comments?: number;
}

interface RedditFeedResponse {
  generated_at: string;
  subs: { name: string; label: string; topic: RedditFeedItem['sub_topic']; ok: boolean; count: number }[];
  items: RedditFeedItem[];
  warnings: string[];
}

const TOPIC_PILL: Record<RedditFeedItem['sub_topic'], string> = {
  news: 'border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300',
  research: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
  'red-team': 'border-rose-500/40 bg-rose-500/10 text-rose-700 dark:text-rose-300',
  'blue-team': 'border-cyan-500/40 bg-cyan-500/10 text-sky-700 dark:text-sky-300',
  osint: 'border-violet-500/40 bg-violet-500/10 text-violet-700 dark:text-violet-300',
  malware: 'border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300',
  help: 'border-slate-300 dark:border-line-1 text-slate-500',
  scams: 'border-orange-500/40 bg-orange-500/10 text-orange-700 dark:text-orange-300',
};

export default function RedditFirehose(): JSX.Element {
  const [searchParams, setSearchParams] = useSearchParams();
  const [data, setData] = useState<RedditFeedResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState(searchParams.get('q') ?? '');
  // Debounce the filter so typing doesn't re-scan the full feed every keystroke;
  // the <input> stays bound to `query` for instant feedback.
  const debouncedQuery = useDebounce(query, 120);
  const [subFilter, setSubFilter] = useState<Set<string>>(new Set(searchParams.get('sub')?.split(',') ?? []));
  const [newOnly, setNewOnly] = useState(false);
  const [refreshKey, setRefreshKey] = useState(0);
  const [visible, setVisible] = useState(60);
  const { previous: lastVisit, markVisited } = useLastVisit('reddit-firehose');

  useEffect(() => {
    const ac = new AbortController();
    setLoading(true);
    setError(null);
    fetch('/api/v1/reddit-feed', { signal: AbortSignal.any([ac.signal, AbortSignal.timeout(15_000)]) })
      .then((r) => {
        if (!r.ok) throw new Error(`upstream ${r.status}`);
        return r.json() as Promise<RedditFeedResponse>;
      })
      .then((d) => {
        setData(d);
      })
      .catch((e: Error) => {
        if (e.name !== 'AbortError') setError(e.message);
      })
      .finally(() => {
        setLoading(false);
      });
    return () => ac.abort();
  }, [refreshKey]);

  useEffect(() => {
    setSearchParams(
      (prev) => {
        const out = new URLSearchParams(prev);
        if (query.trim()) out.set('q', query.trim());
        else out.delete('q');
        if (subFilter.size > 0) out.set('sub', [...subFilter].join(','));
        else out.delete('sub');
        return out;
      },
      { replace: true }
    );
  }, [query, subFilter, setSearchParams]);

  const filtered = useMemo(() => {
    if (!data) return [];
    const q = debouncedQuery.trim().toLowerCase();
    return data.items.filter((it) => {
      if (subFilter.size > 0 && !subFilter.has(it.sub)) return false;
      if (newOnly && !isNewSince(it.pub_date, lastVisit)) return false;
      if (!q) return true;
      return it.title.toLowerCase().includes(q) || it.text.toLowerCase().includes(q) || it.author.includes(q);
    });
  }, [data, debouncedQuery, subFilter, newOnly, lastVisit]);

  // Cap rendered rows; reset when the filter result set changes.
  useEffect(() => {
    setVisible(60);
  }, [debouncedQuery, subFilter, newOnly, data]);

  const postSummaries = usePostSummaries({
    surface: 'Reddit Firehose',
    items: filtered.map((it) => ({
      id: it.link,
      title: it.title,
      body: `${it.title} ${it.text ?? ''}`,
      source: it.author,
    })),
    requireAdmin: false,
  });

  const newCount = useMemo(() => {
    if (!data || !lastVisit) return 0;
    return data.items.filter((it) => isNewSince(it.pub_date, lastVisit)).length;
  }, [data, lastVisit]);

  useEffect(() => {
    if (!data) return;
    const id = window.setTimeout(markVisited, 1500);
    return () => window.clearTimeout(id);
  }, [data, markVisited]);

  const toggleSub = (sub: string) =>
    setSubFilter((prev) => {
      const next = new Set(prev);
      if (next.has(sub)) next.delete(sub);
      else next.add(sub);
      return next;
    });

  return (
    <DataPageLayout
      backTo="/threatintel"
      icon={<MessageSquare size={28} />}
      title="Cybersec Reddit Firehose"
      description="Curated stream from active public cybersec subreddits. Research, advisories, IR write-ups, malware analysis, OSINT, and CTI threads. Same shape as the Telegram firehose. Click a post title to open the Reddit thread."
      headerExtra={<p className="text-xs text-muted font-mono">16 subreddits aggregated. Updated frequently.</p>}
    >
      <section className="surface-card p-4 mb-6">
        <div className="flex items-center gap-3">
          <div className="relative flex-1">
            <Search size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted" />
            <input
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter by title, body text, or author…"
              className="w-full pl-9 pr-4 py-2 bg-surface-200 border border-line-1 rounded font-mono text-sm focus:outline-none focus:border-rose-500 dark:focus:border-rose-400"
              aria-label="Filter Reddit posts"
            />
          </div>
          {newCount > 0 && (
            <button
              type="button"
              onClick={() => setNewOnly((v) => !v)}
              className={`inline-flex items-center gap-1.5 text-xs font-mono px-3 py-2 rounded border ${
                newOnly
                  ? 'border-emerald-500/60 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                  : 'border-emerald-500/40 bg-emerald-500/5 text-emerald-700 dark:text-emerald-300 hover:border-emerald-500/60'
              }`}
              title={`${newCount} posts since your last visit${lastVisit ? ` (${new Date(lastVisit).toLocaleString()})` : ''}`}
            >
              <Sparkles size={12} /> {newCount} new
            </button>
          )}
          <button
            type="button"
            onClick={() => setRefreshKey((k) => k + 1)}
            className="inline-flex items-center gap-1.5 text-xs font-mono px-3 py-2 rounded border border-line-1 hover:border-rose-500/40"
          >
            <RefreshCw size={12} /> refresh
          </button>
        </div>
        {data && (
          <div className="flex flex-wrap items-center gap-1.5 mt-3">
            <span className="text-mini font-mono text-muted mr-1">subreddits:</span>
            {data.subs.map((s) => {
              const active = subFilter.has(s.name);
              return (
                <button
                  key={s.name}
                  type="button"
                  onClick={() => toggleSub(s.name)}
                  title={s.ok ? `${s.count} posts` : 'feed unreachable'}
                  className={`text-mini font-mono px-2 py-1 rounded border ${
                    active
                      ? TOPIC_PILL[s.topic]
                      : s.ok
                        ? 'border-slate-300 dark:border-line-1 text-slate-500'
                        : 'border-slate-300 dark:border-line-1 text-muted opacity-50'
                  }`}
                >
                  {s.label} <span className="opacity-70">· {s.count}</span>
                </button>
              );
            })}
            {subFilter.size > 0 && (
              <button
                type="button"
                onClick={() => setSubFilter(new Set())}
                className="text-mini font-mono text-rose-600 dark:text-rose-400 hover:underline ml-2"
              >
                clear
              </button>
            )}
          </div>
        )}
      </section>

      {data && (
        <p className="text-mini font-mono text-muted mb-4">
          Showing {filtered.length} of {data.items.length} posts · snapshot{' '}
          <span className="text-body">{shortRel(data.generated_at)}</span>
          {data.warnings.length > 0 && (
            <span className="text-amber-600 dark:text-amber-400 ml-2">· {data.warnings.length} feed warnings</span>
          )}
        </p>
      )}

      {/* Aggregate STIX 2.1 view across the visible Reddit posts. Each post
          on its own is short; pooling captures the actors / malware / CVEs
          discussed across the visible cybersec subs today. */}
      {filtered.length > 0 && (
        <FeedAggregateCard
          sourceId="reddit"
          sourceName="Reddit cybersec firehose"
          title="Reddit firehose · today"
          items={filtered.map((it) => ({
            title: it.title,
            body: `${it.sub_label} · ${it.text ?? ''}`,
          }))}
        />
      )}

      {/* Page-level AI summary across the visible Reddit posts. Public
          (requireAdmin={false}) so every visitor sees it. Placed outside
          DataState so it survives a transient empty-filter state — mirrors
          the XFirehose / CyberPulse placement. */}
      {filtered.length > 0 && (
        <>
          <PostAnalysisButton
            title="Reddit Firehose Digest"
            description="AI-powered threat analysis of the current feed."
            source="redditfirehose"
          />
          <AiSummaryCard
            surface="Reddit Firehose"
            items={filtered.slice(0, 30).map((it) => ({
              title: it.title,
              body: `${it.title} ${it.text ?? ''}`,
              source: it.author,
            }))}
            requireAdmin={false}
          />
        </>
      )}

      <DataState
        loading={loading}
        error={error}
        empty={filtered.length === 0}
        emptyLabel={
          query || subFilter.size > 0 ? 'No posts match the current filter.' : 'No posts in the upstream snapshot.'
        }
        onRetry={() => setRefreshKey((k) => k + 1)}
        rows={8}
      >
        <ul className="space-y-2">
          {filtered.slice(0, visible).map((it, i) => (
            <li key={`${it.link}-${i}`} className="surface-card p-3">
              <div>
                <a
                  href={sanitizeUrl(it.link) || undefined}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="group block"
                >
                  <div className="flex items-baseline justify-between gap-2 mb-1 flex-wrap">
                    <span className="font-display font-semibold text-sm text-heading group-hover:text-rose-600 dark:group-hover:text-rose-400 flex-1 min-w-0">
                      {it.title}
                    </span>
                    <ExternalLink size={11} className="text-muted shrink-0" />
                  </div>
                  {it.text && (
                    <p className="text-meta font-mono text-muted leading-relaxed line-clamp-2 mb-1.5">{it.text}</p>
                  )}
                </a>
                <PostSummary text={postSummaries.get(it.link)} />
                <div className="text-mini font-mono text-muted flex items-center gap-2 flex-wrap">
                  <span className={`px-1.5 py-0.5 rounded border ${TOPIC_PILL[it.sub_topic]}`}>{it.sub_label}</span>
                  <span>by {it.author || '-'}</span>
                  {typeof it.score === 'number' && <span title="Upvotes">▲ {it.score}</span>}
                  {typeof it.num_comments === 'number' && (
                    <span className="inline-flex items-center gap-1" title="Comments">
                      <MessageSquare size={11} /> {it.num_comments}
                    </span>
                  )}
                  <span className="ml-auto text-muted" title={it.pub_date}>
                    {shortRel(it.pub_date)}
                  </span>
                </div>
              </div>
            </li>
          ))}
        </ul>
        {filtered.length > visible && (
          <button
            type="button"
            onClick={() => setVisible((v) => v + 60)}
            className="mt-3 w-full rounded-xl border border-line-1 py-2 font-mono text-meta text-muted hover:bg-surface-300 dark:hover:bg-surface-300 transition-colors"
          >
            Show more ({filtered.length - visible} remaining)
          </button>
        )}
      </DataState>
    </DataPageLayout>
  );
}
