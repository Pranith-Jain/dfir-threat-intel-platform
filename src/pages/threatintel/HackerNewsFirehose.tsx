import { useEffect, useMemo, useState } from 'react';
import { sanitizeUrl } from '../../lib/sanitize-url';
import { relativeAgo as shortRel } from '../../lib/relativeTime';
import { ExternalLink, MessageSquare, RefreshCw, Search } from 'lucide-react';
import { DataState } from '../../components/DataState';
import { AiSummaryCard } from '../../components/intel/AiSummaryCard';
import { PostAnalysisButton } from '../../components/threatintel/PostAnalysisButton';

interface HackerNewsFeedItem {
  id: string;
  title: string;
  hn_link: string;
  url: string | null;
  pub_date: string;
  text: string;
  author: string;
  points: number;
  num_comments: number;
  query: string;
}

interface HackerNewsFeedResponse {
  generated_at: string;
  queries: { q: string; ok: boolean; count: number }[];
  items: HackerNewsFeedItem[];
  warnings: string[];
}

export default function HackerNewsFirehose(): JSX.Element {
  const [data, setData] = useState<HackerNewsFeedResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState('');
  const [visible, setVisible] = useState(60);

  const load = () => {
    const ac = new AbortController();
    setLoading(true);
    setError(null);
    fetch('/api/v1/hackernews-feed', { signal: AbortSignal.any([ac.signal, AbortSignal.timeout(20_000)]) })
      .then(async (r) => {
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        return (await r.json()) as HackerNewsFeedResponse;
      })
      .then((d) => {
        setData(d);
        setLoading(false);
      })
      .catch((e: unknown) => {
        if (e instanceof DOMException && e.name === 'AbortError') return;
        setError(e instanceof Error ? e.message : String(e));
        setLoading(false);
      });
    return () => ac.abort();
  };

  useEffect(load, []);

  const filtered = useMemo(() => {
    const items = data?.items ?? [];
    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (it) =>
        it.title.toLowerCase().includes(q) || it.text.toLowerCase().includes(q) || it.author.toLowerCase().includes(q)
    );
  }, [data, query]);

  return (
    <div>
      <div className="flex items-center gap-2 flex-wrap mb-4">
        <div className="relative flex-1 min-w-[220px]">
          <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-muted" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by title, body text, or author…"
            className="w-full rounded-lg border border-line-1 bg-surface-2 py-2 pl-8 pr-3 text-sm text-heading placeholder:text-muted focus:outline-none focus:ring-1 focus:ring-rose-500"
          />
        </div>
        <button
          type="button"
          onClick={load}
          className="inline-flex items-center gap-1.5 rounded-lg border border-line-1 px-3 py-2 text-sm text-heading hover:bg-surface-300"
        >
          <RefreshCw size={14} /> Refresh
        </button>
        {data && (
          <span className="text-xs font-mono text-muted">
            {data.items.length} stories · updated {shortRel(data.generated_at)}
          </span>
        )}
      </div>

      <DataState
        loading={loading}
        error={error}
        empty={!loading && !error && filtered.length === 0}
        emptyLabel="No Hacker News stories matched in the last 7 days."
      >
        {filtered.length > 0 && (
          <div className="mb-4">
            <AiSummaryCard
              surface="Hacker News Firehose"
              dayKey={data?.generated_at?.slice(0, 10)}
              requireAdmin={false}
              autoFetch={false}
              items={filtered.slice(0, 20).map((it) => ({
                title: it.title,
                body: it.text || `by ${it.author}`,
                source: 'Hacker News',
              }))}
            />
          </div>
        )}
        <ul className="space-y-2">
          {filtered.slice(0, visible).map((it) => (
            <li key={it.id} className="rounded-xl border border-line-1 bg-surface-2 p-3">
              <a href={sanitizeUrl(it.url ?? it.hn_link)} target="_blank" rel="noreferrer" className="group block">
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
              <div className="text-mini font-mono text-muted flex items-center gap-2 flex-wrap">
                <span className="px-1.5 py-0.5 rounded border border-orange-500/40 bg-orange-500/10 text-orange-700 dark:text-orange-300">
                  HN · {it.query}
                </span>
                <span>by {it.author || '-'}</span>
                <span title="Points">▲ {it.points}</span>
                <a
                  href={sanitizeUrl(it.hn_link)}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 hover:text-rose-600"
                  title="Discussion on Hacker News"
                >
                  <MessageSquare size={11} /> {it.num_comments}
                </a>
                <PostAnalysisButton
                  compact
                  title={it.title}
                  description={it.text || `by ${it.author}`}
                  source="Hacker News"
                />
                <span className="ml-auto text-muted" title={it.pub_date}>
                  {shortRel(it.pub_date)}
                </span>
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
    </div>
  );
}
