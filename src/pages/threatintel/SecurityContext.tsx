import { useState } from 'react';
import { DataPageLayout } from '../../components/DataPageLayout';
import { useDataFetch } from '../../hooks/useDataFetch';
import { api } from '../../lib/api-client';
import { ExternalLink, Package, Search, Shield, Waves } from 'lucide-react';
import { Github } from '../../components/brand-icons';
import { AiSummaryCard } from '../../components/intel/AiSummaryCard';
import { PostAnalysisButton } from '../../components/threatintel/PostAnalysisButton';

/**
 * SecurityContext workbench — live, keyless enrichment for open-source
 * repositories, packages, CVEs and software stacks.
 *
 * Source: https://api.securitycontext.com (the REST twin of
 * https://mcp.securitycontext.com). Anonymous tier allows 60 req/min per IP;
 * every read goes through our cached /api/v1/securitycontext/* routes so the
 * allowance is shared across visitors. Lookups are explicit — opening the
 * page only fetches the cached index + feed.
 */

type Tab = 'overview' | 'repositories' | 'cve' | 'package' | 'stack' | 'fixes';

interface IndexData {
  dataset?: string;
  counts?: Record<string, number>;
  findings?: Record<string, number>;
  recent_changes?: Record<string, unknown>;
  sources?: Record<string, unknown>;
  _meta?: Record<string, unknown>;
}

interface FeedData {
  items?: Array<{
    id?: string;
    title?: string;
    url?: string;
    date_published?: string;
    content_text?: string;
    tags?: string[];
  }>;
}

const inputCls =
  'w-full px-3 py-2 bg-input-200 border border-line-input rounded-control text-sm text-heading placeholder:text-muted';

const btnCls =
  'px-4 py-2 rounded-control text-sm font-medium bg-brand-600 text-on-fill hover:bg-brand-500 disabled:opacity-50';

function statCards(counts: Record<string, number> | undefined) {
  if (!counts) return [];
  return [
    { label: 'Repositories', value: counts.repositories },
    { label: 'Packages', value: counts.packages },
    { label: 'CVEs', value: counts.cves },
    { label: 'Advisories', value: counts.advisories },
  ].filter((s) => typeof s.value === 'number');
}

export default function SecurityContext(): JSX.Element {
  const {
    data: index,
    loading: indexLoading,
    error: indexError,
    refetch,
  } = useDataFetch<IndexData>({
    url: '/api/v1/securitycontext/',
    ttl: 600_000,
  });
  const { data: feed } = useDataFetch<FeedData>({ url: '/api/v1/securitycontext/feed', ttl: 600_000 });

  const [tab, setTab] = useState<Tab>('overview');
  const [repoQ, setRepoQ] = useState('');
  const [repos, setRepos] = useState<unknown>(null);
  const [cveId, setCveId] = useState('CVE-2021-44228');
  const [cve, setCve] = useState<unknown>(null);
  const [pkg, setPkg] = useState('npm/lodash');
  const [packageData, setPackageData] = useState<unknown>(null);
  const [stackInput, setStackInput] = useState('npm/lodash@4.17.20');
  const [stackData, setStackData] = useState<unknown>(null);
  const [fixes, setFixes] = useState<unknown>(null);
  const [busy, setBusy] = useState('');
  const [err, setErr] = useState<string | null>(null);

  async function run(key: string, fn: () => Promise<unknown>, apply: (v: unknown) => void) {
    setBusy(key);
    setErr(null);
    try {
      apply(await fn());
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy('');
    }
  }

  const tabs: Array<{ id: Tab; label: string }> = [
    { id: 'overview', label: 'Overview' },
    { id: 'repositories', label: 'Repositories' },
    { id: 'cve', label: 'CVE lookup' },
    { id: 'package', label: 'Package' },
    { id: 'stack', label: 'Stack check' },
    { id: 'fixes', label: 'Security fixes' },
  ];

  return (
    <DataPageLayout
      backTo="/threatintel"
      icon={<Package size={28} />}
      title="SecurityContext"
      description={
        <>
          Keyless security context for open-source repositories, packages, NVD products and CVEs — dependencies,
          advisories, exploitation signals, past security fixes and leaked secrets. Data from{' '}
          <a
            href="https://securitycontext.com"
            target="_blank"
            rel="noreferrer"
            className="underline decoration-dotted"
          >
            SecurityContext
          </a>{' '}
          · dataset {index?.dataset ?? '—'} · 60 req/min shared across all visitors.
        </>
      }
      onRetry={refetch}
      loading={indexLoading}
      error={indexError}
      maxWidthClass="max-w-6xl"
    >
      <div className="flex flex-wrap gap-2 mb-5">
        {tabs.map((t) => (
          <button
            key={t.id}
            onClick={() => setTab(t.id)}
            className={`px-4 py-1.5 rounded-full text-sm font-medium border transition-colors ${
              tab === t.id
                ? 'bg-brand-600 text-white border-brand-600'
                : 'text-muted border-line-1 hover:border-brand-400'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {err && <p className="text-sm text-rose-600 dark:text-rose-300 mb-4">{err}</p>}

      {tab === 'overview' && (
        <div className="space-y-5">
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            {statCards(index?.counts).map((s) => (
              <div key={s.label} className="surface-card p-4">
                <p className="text-xs text-muted uppercase tracking-wide">{s.label}</p>
                <p className="text-2xl font-semibold text-heading mt-1">{s.value?.toLocaleString()}</p>
              </div>
            ))}
          </div>
          {index?.findings && (
            <div className="surface-card p-4">
              <h2 className="font-semibold text-heading mb-3 flex items-center gap-2">
                <Shield size={16} /> Findings across the index
              </h2>
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 text-sm">
                {Object.entries(index.findings).map(([k, v]) => (
                  <div key={k} className="flex items-center justify-between gap-2 border-b border-line-1 py-1">
                    <span className="text-muted">{k.replace(/_/g, ' ')}</span>
                    <span className="font-mono text-heading">{Number(v).toLocaleString()}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
          <div className="surface-card p-4">
            <h2 className="font-semibold text-heading mb-3">30-day escalations</h2>
            {(feed?.items ?? []).length > 0 && (
              <div className="mb-3">
                <AiSummaryCard
                  surface="SecurityContext Escalations"
                  requireAdmin={false}
                  autoFetch={false}
                  items={(feed?.items ?? []).slice(0, 20).map((item) => ({
                    title: item.title ?? item.id ?? '',
                    body: item.content_text ?? '',
                    source: 'SecurityContext',
                  }))}
                />
              </div>
            )}
            <div className="grid gap-2">
              {(feed?.items ?? []).slice(0, 25).map((item, i) => (
                <div key={item.id ?? i} className="border-b border-line-1 pb-2">
                  <a
                    href={item.url}
                    target="_blank"
                    rel="noreferrer"
                    className="text-sm text-brand-500 hover:underline"
                  >
                    {item.title ?? item.id}
                  </a>
                  <p className="text-xs text-muted mt-0.5 line-clamp-2">{item.content_text}</p>
                  <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted mt-1">
                    <span>
                      {item.date_published} · {(item.tags ?? []).join(' · ')}
                    </span>
                    <PostAnalysisButton
                      compact
                      title={item.title ?? item.id ?? ''}
                      description={item.content_text ?? ''}
                      source="SecurityContext"
                    />
                  </div>
                </div>
              ))}
              {(feed?.items ?? []).length === 0 && <p className="text-sm text-muted">Feed unavailable.</p>}
            </div>
          </div>
        </div>
      )}

      {tab === 'repositories' && (
        <div className="space-y-4">
          <div className="flex gap-2">
            <input
              value={repoQ}
              onChange={(e) => setRepoQ(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  void run(
                    'repos',
                    () =>
                      api.get(
                        `/api/v1/securitycontext/repositories?limit=25&sort=risk_score${repoQ ? `&q=${encodeURIComponent(repoQ)}` : ''}`
                      ),
                    setRepos
                  );
                }
              }}
              placeholder="Keyword, CVE id, package, organization…"
              className={inputCls}
              aria-label="Repository search"
            />
            <button
              onClick={() =>
                void run(
                  'repos',
                  () =>
                    api.get(
                      `/api/v1/securitycontext/repositories?limit=25&sort=risk_score${repoQ ? `&q=${encodeURIComponent(repoQ)}` : ''}`
                    ),
                  setRepos
                )
              }
              disabled={!!busy}
              className={btnCls}
            >
              <Search size={14} className="inline mr-1" /> Search
            </button>
          </div>
          <JsonResult value={repos} label="repositories" />
        </div>
      )}

      {tab === 'cve' && (
        <div className="space-y-4">
          <div className="flex gap-2">
            <input
              value={cveId}
              onChange={(e) => setCveId(e.target.value)}
              placeholder="CVE-2021-44228"
              className={inputCls}
              aria-label="CVE id"
            />
            <button
              onClick={() =>
                void run(
                  'cve',
                  () => api.get(`/api/v1/securitycontext/cve/${encodeURIComponent(cveId.trim())}`),
                  setCve
                )
              }
              disabled={!!busy}
              className={btnCls}
            >
              Look up
            </button>
          </div>
          <JsonResult value={cve} label="CVE" />
        </div>
      )}

      {tab === 'package' && (
        <div className="space-y-4">
          <div className="flex gap-2">
            <input
              value={pkg}
              onChange={(e) => setPkg(e.target.value)}
              placeholder="ecosystem/name (e.g. npm/lodash)"
              className={inputCls}
              aria-label="Package"
            />
            <button
              onClick={() =>
                void run('pkg', () => api.get(`/api/v1/securitycontext/package/${pkg.trim()}`), setPackageData)
              }
              disabled={!!busy}
              className={btnCls}
            >
              Look up
            </button>
          </div>
          <JsonResult value={packageData} label="package" />
        </div>
      )}

      {tab === 'stack' && (
        <div className="space-y-4">
          <p className="text-sm text-muted">
            Up to 50 comma-separated <code>ecosystem/name@version</code> entries (GET) — each receives an affected /
            clean / undetermined verdict with advisories and fixed versions.
          </p>
          <textarea
            value={stackInput}
            onChange={(e) => setStackInput(e.target.value)}
            rows={3}
            className={inputCls}
            aria-label="Stack packages"
          />
          <button
            onClick={() =>
              void run(
                'stack',
                () => api.get(`/api/v1/securitycontext/stack?p=${encodeURIComponent(stackInput.trim())}`),
                setStackData
              )
            }
            disabled={!!busy}
            className={btnCls}
          >
            <Waves size={14} className="inline mr-1" /> Check stack
          </button>
          <JsonResult value={stackData} label="stack" />
        </div>
      )}

      {tab === 'fixes' && (
        <div className="space-y-4">
          <button
            onClick={() =>
              void run('fixes', () => api.get('/api/v1/securitycontext/security-fixes?limit=50'), setFixes)
            }
            disabled={!!busy}
            className={btnCls}
          >
            Load recent security fixes
          </button>
          <JsonResult value={fixes} label="security fixes" />
        </div>
      )}

      <div className="mt-8 surface-card p-4 text-xs text-muted flex flex-wrap items-center gap-3">
        <Github size={14} />
        <span>
          Keyless public API ·{' '}
          <a
            href="https://securitycontext.com/docs#connect"
            target="_blank"
            rel="noreferrer"
            className="text-brand-500 underline decoration-dotted"
          >
            install guide and tool reference
          </a>{' '}
          ·{' '}
          <a
            href="https://api.securitycontext.com/v1/guide"
            target="_blank"
            rel="noreferrer"
            className="text-brand-500 underline decoration-dotted"
          >
            filter / sort / facet guide <ExternalLink size={11} className="inline" />
          </a>
        </span>
      </div>
    </DataPageLayout>
  );
}

/** Compact read-only JSON viewer. Upstream payloads are untrusted data. */
function JsonResult({ value, label }: { value: unknown; label: string }): JSX.Element {
  if (value === null) return <p className="text-sm text-muted">No {label} loaded yet.</p>;
  return (
    <div className="surface-card p-4 max-h-[36rem] overflow-auto">
      <pre className="text-xs text-muted whitespace-pre-wrap break-words">
        {JSON.stringify(value, null, 2).slice(0, 60_000)}
      </pre>
    </div>
  );
}
