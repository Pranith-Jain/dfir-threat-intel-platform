/** Darkus — working in-site reimplementation of the Darkus onion searcher
 *  (github.com/Lucksi/Darkus, GPL-3.0). Original TypeScript; upstream code,
 *  CSS, images and prose are not vendored. Ahmia's clear-web search and banned
 *  list are proxied read-only; .onion engines are deep-linked because Workers
 *  cannot open a Tor SOCKS circuit. */
import { useState, type JSX } from 'react';
import {
  AlertTriangle,
  Copy,
  Download,
  ExternalLink,
  Fingerprint,
  Search,
  ShieldOff,
  TerminalSquare,
} from 'lucide-react';
import { DataPageLayout } from '../../components/DataPageLayout';
import { PageMeta } from '../../components/PageMeta';
import { useDataFetch } from '../../hooks/useDataFetch';
import { api } from '../../lib/api-client';
import { sanitizeUrl } from '../../lib/sanitize-url';

interface Engine {
  id: string;
  name: string;
  kind: 'clearnet' | 'onion';
  access: 'live' | 'live-only';
  description: string;
  url: string;
  days: string[];
  requiresTor: boolean;
  note?: string;
}

interface Result {
  title: string;
  url: string;
  description: string;
  timestamp: string | null;
  md5: string;
}

interface SearchResponse {
  engine: string;
  liveOnly?: boolean;
  reason?: string;
  deepLink?: string;
  count?: number;
  results?: Result[];
  error?: string;
}

interface BlacklistResponse {
  url: string;
  hash: string;
  listed: boolean | null;
  unavailable?: boolean;
  reason?: string;
  note?: string;
}

interface EnginesData {
  engines: Engine[];
  commands: Array<{ name: string; detail: string }>;
  stats: { engines: number; live: number; torOnly: number; commands: number };
  note: string;
}

type Tab = 'search' | 'blacklist' | 'engines' | 'report' | 'about';
const TABS: Array<{ id: Tab; label: string; icon: typeof Search }> = [
  { id: 'search', label: 'Search', icon: Search },
  { id: 'blacklist', label: 'Banned-list check', icon: ShieldOff },
  { id: 'engines', label: 'Engines & commands', icon: TerminalSquare },
  { id: 'report', label: 'Report', icon: Download },
  { id: 'about', label: 'About', icon: Fingerprint },
];

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <label className="block">
      <span className="mb-1 block text-mini font-medium text-muted">{label}</span>
      {children}
    </label>
  );
}

const inputClass =
  'w-full rounded-lg border border-line-1 bg-surface-100 px-3 py-2 text-mini text-fg placeholder:text-muted focus:border-sky-500 focus:outline-none';

export default function Darkus(): JSX.Element {
  const [tab, setTab] = useState<Tab>('search');
  const [engine, setEngine] = useState('ahmia');
  const [query, setQuery] = useState('');
  const [days, setDays] = useState('7');
  const [searching, setSearching] = useState(false);
  const [searchData, setSearchData] = useState<SearchResponse | null>(null);
  const [searchError, setSearchError] = useState<string | null>(null);
  const [checkUrl, setCheckUrl] = useState('');
  const [checking, setChecking] = useState(false);
  const [checkData, setCheckData] = useState<BlacklistResponse | null>(null);
  const [format, setFormat] = useState<'txt' | 'md' | 'html' | 'dk'>('txt');
  const [report, setReport] = useState<string | null>(null);
  const [reportError, setReportError] = useState<string | null>(null);
  const { data } = useDataFetch<EnginesData>({ url: '/api/v1/darkus/engines', ttl: 30 * 60_000 });

  async function runSearch() {
    if (!query.trim()) return;
    setSearching(true);
    setSearchError(null);
    setSearchData(null);
    try {
      setSearchData(await api.post<SearchResponse>('/api/v1/darkus/search', { engine, query: query.trim(), days }));
    } catch (e) {
      setSearchError(e instanceof Error ? e.message : 'Search failed');
    } finally {
      setSearching(false);
    }
  }

  async function runCheck(url: string) {
    if (!url.trim()) return;
    setChecking(true);
    try {
      setCheckData(await api.post<BlacklistResponse>('/api/v1/darkus/blacklist', { url: url.trim() }));
    } catch (e) {
      setCheckData({
        url,
        hash: '',
        listed: null,
        unavailable: true,
        reason: e instanceof Error ? e.message : 'check failed',
      });
    } finally {
      setChecking(false);
    }
  }

  async function buildReport() {
    setReportError(null);
    setReport(null);
    try {
      const res = await api.post<{ content: string }>('/api/v1/darkus/report', {
        engineName: data?.engines.find((e) => e.id === engine)?.name ?? 'Darkus',
        format,
        results: searchData?.results ?? [],
      });
      setReport(res.content);
    } catch (e) {
      setReportError(e instanceof Error ? e.message : 'Report failed');
    }
  }

  function downloadReport() {
    if (report == null) return;
    const ext = format === 'html' ? 'html' : format === 'dk' ? 'Dk' : format === 'md' ? 'md' : 'txt';
    const type = format === 'html' ? 'text/html' : 'text/plain';
    const blob = new Blob([report], { type });
    const href = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = href;
    a.download = `darkus-report.${ext}`;
    a.click();
    URL.revokeObjectURL(href);
  }

  const selected = data?.engines.find((e) => e.id === engine);

  return (
    <DataPageLayout
      backTo="/dfir"
      icon={<Fingerprint size={28} />}
      title="Darkus"
      description="An in-site reimplementation of the Darkus onion searcher: search Ahmia's public surface, check the banned list by MD5 and export results."
      maxWidthClass="max-w-7xl"
    >
      <PageMeta
        title="Darkus — onion link search & banned-list check"
        description="Search the clear-web Ahmia index, check a URL against Ahmia's MD5 banned list, and export txt/Markdown/HTML/.Dk reports."
        section="DFIR"
        canonicalPath="/dfir/darkus"
      />

      <div className="mb-5 flex flex-wrap gap-1.5" role="tablist" aria-label="Darkus sections">
        {TABS.map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            type="button"
            role="tab"
            aria-selected={tab === id}
            onClick={() => setTab(id)}
            className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-mini font-medium ${tab === id ? 'border-sky-500/50 bg-sky-500/10 text-sky-700 dark:text-sky-300' : 'border-line-1 text-muted hover:text-heading'}`}
          >
            <Icon size={13} /> {label}
          </button>
        ))}
      </div>

      {tab === 'search' && (
        <div className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-[1fr_1fr_auto] sm:items-end">
            <Field label="Engine">
              <select value={engine} onChange={(e) => setEngine(e.target.value)} className={inputClass}>
                {(data?.engines ?? []).map((e) => (
                  <option key={e.id} value={e.id}>
                    {e.name}
                    {e.requiresTor ? ' (Tor only)' : ''}
                  </option>
                ))}
                {!data && <option value="ahmia">Ahmia (clear web)</option>}
              </select>
            </Field>
            <Field label="Search term">
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && runSearch()}
                placeholder="e.g. ransomware"
                className={inputClass}
              />
            </Field>
            <button
              type="button"
              onClick={runSearch}
              disabled={searching || !query.trim()}
              className="rounded-lg bg-sky-600 px-4 py-2 text-mini font-medium text-on-fill disabled:opacity-50"
            >
              {searching ? 'searching…' : 'Search'}
            </button>
          </div>
          {selected?.days && selected.days.length > 0 && (
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-mini text-muted">Window</span>
              {selected.days.map((d) => (
                <button
                  key={d}
                  type="button"
                  aria-pressed={days === d}
                  onClick={() => setDays(d)}
                  className={`rounded-full border px-2.5 py-1 font-mono text-mini ${days === d ? 'border-sky-500/50 bg-sky-500/10 text-sky-700 dark:text-sky-300' : 'border-line-1 text-muted'}`}
                >
                  {d === 'all' ? 'all' : `${d}d`}
                </button>
              ))}
            </div>
          )}
          {selected?.requiresTor && (
            <div className="flex items-start gap-2 rounded-lg border border-amber-500/40 bg-amber-500/5 p-3 text-mini text-muted">
              <AlertTriangle className="mt-0.5 shrink-0 text-amber-600 dark:text-amber-400" size={14} />
              <span>
                {selected.note ?? 'Requires Tor.'} The result below is an upstream deep link, not a fetch from this
                site.
              </span>
            </div>
          )}
          {searchError && <p className="text-mini text-rose-600 dark:text-rose-400">{searchError}</p>}
          {searchData?.liveOnly && (
            <div className="rounded-lg border border-line-1 bg-surface-100 p-4">
              <p className="text-mini text-muted">{searchData.reason}</p>
              <a
                href={sanitizeUrl(searchData.deepLink ?? '#')}
                target="_blank"
                rel="noreferrer"
                className="mt-2 inline-flex items-center gap-1 text-mini font-medium text-sky-600 hover:underline dark:text-sky-400"
              >
                Open on upstream <ExternalLink size={12} />
              </a>
            </div>
          )}
          {searchData?.results && (
            <>
              <p className="text-mini text-muted">
                {searchData.count} result{searchData.count === 1 ? '' : 's'} · addresses are plain text, not
                endorsements
              </p>
              <div className="overflow-x-auto rounded-lg border border-line-1">
                <table className="w-full text-mini">
                  <thead className="bg-surface-200 text-muted">
                    <tr>
                      <th className="px-3 py-2 text-left">Title</th>
                      <th className="px-3 py-2 text-left">Address</th>
                      <th className="px-3 py-2 text-left">MD5</th>
                      <th className="px-3 py-2 text-left">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {searchData.results.map((r) => (
                      <tr key={`${r.url}-${r.md5}`} className="border-t border-line-1">
                        <td className="max-w-xs px-3 py-2 text-fg">
                          <div className="truncate" title={r.title}>
                            {r.title}
                          </div>
                          <div className="truncate text-muted" title={r.description}>
                            {r.description}
                          </div>
                        </td>
                        <td className="max-w-xs px-3 py-2 font-mono text-muted">
                          <span className="block truncate" title={r.url}>
                            {r.url}
                          </span>
                        </td>
                        <td className="px-3 py-2 font-mono text-muted">{r.md5.slice(0, 10)}…</td>
                        <td className="px-3 py-2">
                          <div className="flex gap-2">
                            <button
                              type="button"
                              title="Copy address"
                              onClick={() => navigator.clipboard?.writeText(r.url)}
                              className="text-sky-600 hover:underline dark:text-sky-400"
                            >
                              <Copy size={13} />
                            </button>
                            <button
                              type="button"
                              title="Check banned list"
                              onClick={() => {
                                setCheckUrl(r.url);
                                runCheck(r.url);
                                setTab('blacklist');
                              }}
                              className="text-sky-600 hover:underline dark:text-sky-400"
                            >
                              <ShieldOff size={13} />
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>
      )}

      {tab === 'blacklist' && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-end gap-3">
            <div className="min-w-[18rem] flex-1">
              <Field label="URL to check">
                <input
                  value={checkUrl}
                  onChange={(e) => setCheckUrl(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && runCheck(checkUrl)}
                  placeholder="http://example.onion/"
                  className={inputClass}
                />
              </Field>
            </div>
            <button
              type="button"
              onClick={() => runCheck(checkUrl)}
              disabled={checking || !checkUrl.trim()}
              className="rounded-lg bg-sky-600 px-4 py-2 text-mini font-medium text-on-fill disabled:opacity-50"
            >
              {checking ? 'checking…' : 'Check'}
            </button>
          </div>
          {checkData && (
            <div className="rounded-lg border border-line-1 bg-surface-100 p-4 text-mini">
              <div className="font-mono text-muted">{checkData.url}</div>
              <div className="mt-1 font-mono text-muted">MD5: {checkData.hash || '—'}</div>
              <div className="mt-2 font-semibold text-heading">
                {checkData.listed === true
                  ? 'Listed as banned'
                  : checkData.listed === false
                    ? 'Not on the list'
                    : `Unavailable${checkData.reason ? ` — ${checkData.reason}` : ''}`}
              </div>
              {checkData.note && <p className="mt-2 text-muted">{checkData.note}</p>}
            </div>
          )}
        </div>
      )}

      {tab === 'engines' && data && (
        <div className="space-y-4">
          <div className="grid gap-2 sm:grid-cols-4">
            {[
              ['Engines', data.stats.engines],
              ['Live (clear web)', data.stats.live],
              ['Tor-only', data.stats.torOnly],
              ['Commands', data.stats.commands],
            ].map(([label, value]) => (
              <div key={String(label)} className="rounded-lg border border-line-1 bg-surface-100 p-3">
                <div className="font-mono text-base font-semibold">{value}</div>
                <div className="text-mini text-muted">{label}</div>
              </div>
            ))}
          </div>
          <div className="overflow-x-auto rounded-lg border border-line-1">
            <table className="w-full text-mini">
              <thead className="bg-surface-200 text-muted">
                <tr>
                  <th className="px-3 py-2 text-left">Engine</th>
                  <th className="px-3 py-2 text-left">Access</th>
                  <th className="px-3 py-2 text-left">Description</th>
                  <th className="px-3 py-2 text-left">Link</th>
                </tr>
              </thead>
              <tbody>
                {data.engines.map((e) => (
                  <tr key={e.id} className="border-t border-line-1">
                    <td className="px-3 py-2 font-medium text-heading">{e.name}</td>
                    <td className="px-3 py-2 font-mono text-muted">{e.access}</td>
                    <td className="max-w-md px-3 py-2 text-muted">{e.description}</td>
                    <td className="px-3 py-2">
                      <a
                        href={sanitizeUrl(e.url)}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1 text-sky-600 hover:underline dark:text-sky-400"
                      >
                        <ExternalLink size={12} />
                      </a>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="grid gap-2 sm:grid-cols-2">
            {data.commands.map((cmd) => (
              <div key={cmd.name} className="rounded border border-line-1 p-2 text-mini">
                <span className="font-mono text-heading">{cmd.name}</span>
                <span className="ml-2 text-muted">{cmd.detail}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === 'report' && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-end gap-3">
            <Field label="Format">
              <select
                value={format}
                onChange={(e) => setFormat(e.target.value as typeof format)}
                className={inputClass}
              >
                <option value="txt">txt</option>
                <option value="md">Markdown</option>
                <option value="html">HTML</option>
                <option value="dk">.Dk (base64)</option>
              </select>
            </Field>
            <button
              type="button"
              onClick={buildReport}
              className="rounded-lg bg-sky-600 px-4 py-2 text-mini font-medium text-on-fill"
            >
              Build from current results
            </button>
            {report != null && (
              <button
                type="button"
                onClick={downloadReport}
                className="inline-flex items-center gap-1 rounded-lg border border-line-1 px-3 py-2 text-mini text-fg"
              >
                <Download size={13} /> Download
              </button>
            )}
          </div>
          <p className="text-mini text-muted">
            Reports are generated locally from the search results above; no upstream call is made.
          </p>
          {reportError && <p className="text-mini text-rose-600 dark:text-rose-400">{reportError}</p>}
          {report != null && (
            <pre className="max-h-96 overflow-auto whitespace-pre-wrap rounded-lg border border-line-1 bg-surface-100 p-3 font-mono text-mini text-fg">
              {report}
            </pre>
          )}
        </div>
      )}

      {tab === 'about' && (
        <div className="space-y-3 rounded-xl border border-line-1 bg-surface-100 p-4 text-mini leading-relaxed text-muted">
          <p>
            Original TypeScript reimplementation of the search flow documented by{' '}
            <a
              href="https://github.com/Lucksi/Darkus"
              target="_blank"
              rel="noreferrer"
              className="text-sky-600 hover:underline dark:text-sky-400"
            >
              Lucksi/Darkus <ExternalLink size={11} className="inline" />
            </a>{' '}
            (GPL-3.0, © Luca Garofalo). No upstream code, CSS, images or prose are vendored.
          </p>
          <p>
            Research and educational use only. An address or a banned-list hit is a reputation signal, not a verdict
            about a site; exercise caution and follow local law.
          </p>
          <p>
            Cloudflare Workers cannot open a Tor SOCKS circuit, so onion engines and the onion blacklist mirror are
            deep-linked rather than fetched. Only Ahmia's public clear-web search and banned list are proxied,
            read-only.
          </p>
        </div>
      )}
    </DataPageLayout>
  );
}
