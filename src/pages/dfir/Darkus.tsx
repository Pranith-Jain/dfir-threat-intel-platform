/** Darkus — working in-site reimplementation of the Darkus onion searcher
 *  (github.com/Lucksi/Darkus, GPL-3.0). Original TypeScript; upstream code,
 *  CSS, images and prose are not vendored. Ahmia's clear-web search and banned
 *  list are proxied read-only; .onion engines are deep-linked because Workers
 *  cannot open a Tor SOCKS circuit. */
import { useState, type JSX } from 'react';
import { AlertTriangle, Download, ExternalLink, Fingerprint, ShieldOff } from 'lucide-react';
import { DataPageLayout } from '../../components/DataPageLayout';
import { PageMeta } from '../../components/PageMeta';
import { Button } from '../../components/ui/Button';
import { CopyButton } from '../../components/ui/CopyButton';
import { Field, Input, Select } from '../../components/ui/Input';
import { TabBar } from '../../components/ui/TabBar';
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
const TABS: Array<{ id: Tab; label: string }> = [
  { id: 'search', label: 'Search' },
  { id: 'blacklist', label: 'Banned-list check' },
  { id: 'engines', label: 'Engines & commands' },
  { id: 'report', label: 'Report' },
  { id: 'about', label: 'About' },
];

const LINK = 'inline-flex items-center gap-1 text-accent-text hover:underline';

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

  const selected = data?.engines.find((e) => e.id === engine);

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
    setCheckData(null);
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

      <TabBar tabs={TABS} active={tab} onChange={(id) => setTab(id as Tab)} label="Darkus sections" className="mb-5" />

      {tab === 'search' && (
        <div className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-[1fr_1fr_auto] sm:items-end">
            <Field label="Engine" htmlFor="darkus-engine">
              <Select
                id="darkus-engine"
                value={engine}
                onChange={(e) => {
                  setEngine(e.target.value);
                  // A result set belongs to the engine that produced it.
                  setSearchData(null);
                  setSearchError(null);
                }}
              >
                {(data?.engines ?? []).map((e) => (
                  <option key={e.id} value={e.id}>
                    {e.name}
                    {e.requiresTor ? ' (Tor only)' : ''}
                  </option>
                ))}
                {!data && <option value="ahmia">Ahmia (clear web)</option>}
              </Select>
            </Field>
            <Field label="Search term" htmlFor="darkus-query">
              <Input
                id="darkus-query"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && runSearch()}
                placeholder="e.g. ransomware"
                className="py-1.5"
              />
            </Field>
            <Button variant="primary-brand" size="sm" loading={searching} disabled={!query.trim()} onClick={runSearch}>
              Search
            </Button>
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
                  className={`rounded-control border px-2.5 py-1 font-mono text-mini ${
                    days === d
                      ? 'border-brand-500/60 bg-brand-500/10 text-brand-600 dark:text-brand-400'
                      : 'border-line-1 text-muted'
                  }`}
                >
                  {d === 'all' ? 'all' : `${d}d`}
                </button>
              ))}
            </div>
          )}
          {selected?.requiresTor && (
            <div className="flex items-start gap-2 rounded-card border border-amber-500/40 bg-amber-500/5 p-3 text-mini text-muted">
              <AlertTriangle className="mt-0.5 shrink-0 text-amber-600 dark:text-amber-400" size={14} />
              <span>
                {selected.note ?? 'Requires Tor.'} The result below is an upstream deep link, not a fetch from this
                site.
              </span>
            </div>
          )}
          {searchError && (
            <p className="text-mini text-rose-600 dark:text-rose-400" role="alert">
              {searchError}
            </p>
          )}
          <div aria-live="polite">
            {searchData?.liveOnly && (
              <div className="rounded-card border border-line-1 bg-surface-100 p-4">
                <p className="text-mini text-muted">{searchData.reason}</p>
                <a
                  href={sanitizeUrl(searchData.deepLink ?? '#')}
                  target="_blank"
                  rel="noreferrer"
                  className={`${LINK} mt-2 text-mini font-medium`}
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
                <div className="mt-2 overflow-x-auto rounded-card border border-line-1">
                  <table className="w-full text-mini">
                    <caption className="sr-only">Ahmia clear-web search results for the current query</caption>
                    <thead className="bg-surface-200 text-muted">
                      <tr>
                        <th scope="col" className="px-3 py-2 text-left">
                          Title
                        </th>
                        <th scope="col" className="px-3 py-2 text-left">
                          Address
                        </th>
                        <th scope="col" className="px-3 py-2 text-left">
                          MD5
                        </th>
                        <th scope="col" className="px-3 py-2 text-left">
                          Actions
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {searchData.results.map((r, i) => (
                        <tr key={`${r.url}-${i}`} className="border-t border-line-1">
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
                          <td className="px-3 py-2 font-mono text-muted" title={r.md5}>
                            {r.md5.slice(0, 10)}…
                          </td>
                          <td className="px-3 py-2">
                            <div className="flex items-center gap-1">
                              <CopyButton text={r.url} label={`Copy address ${r.url}`} variant="ghost" size="sm" />
                              <button
                                type="button"
                                aria-label={`Check ${r.url} against the banned list`}
                                title="Check banned list"
                                onClick={() => {
                                  setCheckUrl(r.url);
                                  void runCheck(r.url);
                                  setTab('blacklist');
                                }}
                                className="rounded-control p-1 text-muted hover:bg-wash hover:text-accent-text"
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
        </div>
      )}

      {tab === 'blacklist' && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-end gap-3">
            <div className="min-w-[18rem] flex-1">
              <Field label="URL to check" htmlFor="darkus-check">
                <Input
                  id="darkus-check"
                  value={checkUrl}
                  onChange={(e) => setCheckUrl(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && runCheck(checkUrl)}
                  placeholder="http://example.onion/"
                  className="py-1.5"
                />
              </Field>
            </div>
            <Button
              variant="primary-brand"
              size="sm"
              loading={checking}
              disabled={!checkUrl.trim()}
              onClick={() => runCheck(checkUrl)}
            >
              Check
            </Button>
          </div>
          <div aria-live="polite">
            {checkData && (
              <div className="rounded-card border border-line-1 bg-surface-100 p-4 text-mini">
                <div className="break-all font-mono text-muted">{checkData.url}</div>
                <div className="mt-1 break-all font-mono text-muted">MD5: {checkData.hash || '—'}</div>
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
              <div key={String(label)} className="rounded-card border border-line-1 bg-surface-100 p-3">
                <div className="font-mono text-base font-semibold text-heading">{value}</div>
                <div className="text-mini text-muted">{label}</div>
              </div>
            ))}
          </div>
          <div className="overflow-x-auto rounded-card border border-line-1">
            <table className="w-full text-mini">
              <caption className="sr-only">Darkus search engines and their access mode</caption>
              <thead className="bg-surface-200 text-muted">
                <tr>
                  <th scope="col" className="px-3 py-2 text-left">
                    Engine
                  </th>
                  <th scope="col" className="px-3 py-2 text-left">
                    Access
                  </th>
                  <th scope="col" className="px-3 py-2 text-left">
                    Description
                  </th>
                  <th scope="col" className="px-3 py-2 text-left">
                    Link
                  </th>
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
                        className={LINK}
                        aria-label={`Open ${e.name}`}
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
              <div key={cmd.name} className="rounded-control border border-line-1 p-2 text-mini">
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
            <Field label="Format" htmlFor="darkus-format">
              <Select
                id="darkus-format"
                value={format}
                onChange={(e) => setFormat(e.target.value as typeof format)}
                className="py-1.5"
              >
                <option value="txt">txt</option>
                <option value="md">Markdown</option>
                <option value="html">HTML</option>
                <option value="dk">.Dk (base64)</option>
              </Select>
            </Field>
            <Button variant="primary-brand" size="sm" onClick={buildReport}>
              Build from current results
            </Button>
            {report != null && (
              <Button variant="secondary" size="sm" icon={<Download size={13} />} onClick={downloadReport}>
                Download
              </Button>
            )}
          </div>
          <p className="text-mini text-muted">
            Reports are generated locally from the search results above; no upstream call is made.
          </p>
          {reportError && (
            <p className="text-mini text-rose-600 dark:text-rose-400" role="alert">
              {reportError}
            </p>
          )}
          <div aria-live="polite">
            {report != null && (
              <pre className="max-h-96 overflow-auto whitespace-pre-wrap rounded-card border border-line-1 bg-surface-100 p-3 font-mono text-mini text-fg">
                {report}
              </pre>
            )}
          </div>
        </div>
      )}

      {tab === 'about' && (
        <div className="space-y-3 rounded-card border border-line-1 bg-surface-100 p-4 text-mini leading-relaxed text-muted">
          <p>
            Original TypeScript reimplementation of the search flow documented by{' '}
            <a href="https://github.com/Lucksi/Darkus" target="_blank" rel="noreferrer" className={LINK}>
              Lucksi/Darkus <ExternalLink size={11} />
            </a>{' '}
            (GPL-3.0, © Luca Garofalo). No upstream code, CSS, images or prose are vendored.
          </p>
          <p>
            Research and educational use only. An address or a banned-list hit is a reputation signal, not a verdict
            about a site; exercise caution and follow local law.
          </p>
          <p>
            Cloudflare Workers cannot open a Tor SOCKS circuit, so onion engines and the onion blacklist mirror are
            deep-linked rather than fetched. Only Ahmia&apos;s public clear-web search and banned list are proxied,
            read-only.
          </p>
        </div>
      )}
    </DataPageLayout>
  );
}
