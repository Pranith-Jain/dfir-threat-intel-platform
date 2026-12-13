import { useMemo, useState } from 'react';
import { DataPageLayout } from '../../components/DataPageLayout';
import { Modal } from '../../components/ui/Modal';
import { useDataFetch } from '../../hooks/useDataFetch';
import { ExternalLink, Radar, Search, ShieldCheck } from 'lucide-react';
import { AiSummaryCard } from '../../components/intel/AiSummaryCard';
import { PostAnalysisButton } from '../../components/threatintel/PostAnalysisButton';

/**
 * Rulehound — searchable catalog of ~12k MITRE ATT&CK detection rules mirrored
 * from a public Google Sheet. The mirror is a compact static asset
 * (public/data/rulehound/index.json, built by scripts/build-rulehound.mjs) so
 * the whole catalog is searchable client-side with no API key and no upstream
 * hop. Only metadata + upstream source links are stored — rule bodies remain
 * at their repositories.
 */

interface RulehoundTactic {
  tactic: string;
  tacticId: string | null;
}

interface RulehoundRule {
  id: string;
  title: string;
  source: string;
  severity: string;
  platform: string;
  created: string | null;
  url: string | null;
  ingestedAt: string | null;
  techniqueIds: string[];
  techniqueNames: string[];
  tactics: RulehoundTactic[];
}

interface RulehoundIndex {
  source: string;
  sourceUrl: string;
  license: string;
  builtAt: string;
  syncedAt: string | null;
  about: string;
  counts: {
    rules: number;
    tabRows: number;
    tabs: number;
    techniques: number;
    sources: Record<string, number>;
    severities: Record<string, number>;
  };
  tabs: Array<{ tactic: string; tacticId: string | null; rows: number; name: string; gid: string; url: string }>;
  ruleSources: Array<{ name: string; rules: number; commit: string | null }>;
  rules: RulehoundRule[];
}

const inputCls =
  'w-full px-3 py-2 bg-input-200 border border-line-input rounded-control text-sm text-heading placeholder:text-muted';

const SEVERITY_STYLES: Record<string, string> = {
  critical: 'text-rose-700 dark:text-rose-300 bg-rose-50 dark:bg-rose-950/40 border-rose-300 dark:border-rose-800',
  high: 'text-orange-700 dark:text-orange-300 bg-orange-50 dark:bg-orange-950/40 border-orange-300 dark:border-orange-800',
  medium: 'text-amber-700 dark:text-amber-300 bg-amber-50 dark:bg-amber-950/40 border-amber-300 dark:border-amber-800',
  low: 'text-sky-700 dark:text-sky-300 bg-sky-50 dark:bg-sky-950/40 border-sky-300 dark:border-sky-800',
  info: 'text-slate-600 dark:text-slate-400 bg-slate-50 dark:bg-slate-900/40 border-slate-300 dark:border-slate-700',
};

function severityKey(value: string): string {
  const v = value.toLowerCase();
  if (v === 'informational') return 'info';
  return Object.keys(SEVERITY_STYLES).includes(v) ? v : 'info';
}

function fmtDate(d: string | null): string {
  if (!d) return '';
  const iso = d.includes('/') ? d.replace(/(\d+)\/(\d+)\/(\d+)/, '$3-$1-$2') : d;
  const t = new Date(iso);
  return Number.isNaN(t.getTime())
    ? d.slice(0, 10)
    : t.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });
}

type Tab = 'rules' | 'tactics' | 'sources' | 'about';
const PAGE_SIZES = [25, 50, 100];

export default function RulehoundCatalog(): JSX.Element {
  const { data, loading, error, refetch } = useDataFetch<RulehoundIndex>({
    url: '/data/rulehound/index.json',
    ttl: 600_000,
  });
  const [tab, setTab] = useState<Tab>('rules');
  const [q, setQ] = useState('');
  const [source, setSource] = useState('');
  const [severity, setSeverity] = useState('');
  const [tactic, setTactic] = useState('');
  const [technique, setTechnique] = useState('');
  const [page, setPage] = useState(0);
  const [pageSize, setPageSize] = useState(50);
  const [selected, setSelected] = useState<RulehoundRule | null>(null);

  const sourceOptions = useMemo(() => Object.keys(data?.counts.sources ?? {}).sort(), [data]);
  const severityOptions = useMemo(() => Object.keys(data?.counts.severities ?? {}).sort(), [data]);
  const tacticOptions = useMemo(() => (data?.tabs ?? []).map((t) => t.tactic), [data]);

  const filtered = useMemo(() => {
    const needle = q.trim().toLowerCase();
    const tech = technique.trim().toUpperCase();
    return (data?.rules ?? []).filter((r) => {
      if (source && r.source !== source) return false;
      if (severity && r.severity.toLowerCase() !== severity.toLowerCase()) return false;
      if (tactic && !r.tactics.some((t) => t.tactic === tactic || t.tacticId === tactic)) return false;
      if (tech && !r.techniqueIds.some((id) => id.toUpperCase() === tech)) return false;
      if (
        needle &&
        !`${r.title} ${r.id} ${r.source} ${r.platform} ${r.techniqueIds.join(' ')} ${r.techniqueNames.join(' ')}`
          .toLowerCase()
          .includes(needle)
      ) {
        return false;
      }
      return true;
    });
  }, [data, q, source, severity, tactic, technique]);

  const pageCount = Math.max(1, Math.ceil(filtered.length / pageSize));
  const safePage = Math.min(page, pageCount - 1);
  const pageItems = useMemo(
    () => filtered.slice(safePage * pageSize, safePage * pageSize + pageSize),
    [filtered, safePage, pageSize]
  );

  function resetPage<T>(setter: (v: T) => void) {
    return (v: T) => {
      setter(v);
      setPage(0);
    };
  }

  const tabs: Array<{ id: Tab; label: string }> = [
    { id: 'rules', label: `Rules (${data?.counts.rules?.toLocaleString() ?? '…'})` },
    { id: 'tactics', label: `Tactics (${data?.counts.tabs ?? '…'})` },
    { id: 'sources', label: 'Sources' },
    { id: 'about', label: 'About' },
  ];

  return (
    <DataPageLayout
      backTo="/threatintel"
      icon={<Radar size={28} />}
      title="Rulehound Detection Catalog"
      description={
        <>
          Searchable catalog of <strong className="text-heading">{data?.counts.rules?.toLocaleString() ?? '…'}</strong>{' '}
          detection rules from Sigma, Splunk, Elastic, Sublime, Panther and Anvilogic, mapped to MITRE ATT&amp;CK
          tactics and techniques. Mirrored from a public Google Sheet · synced {data?.syncedAt ?? '—'}. Metadata and
          links only — rule bodies stay at their upstream repositories.
        </>
      }
      onRetry={refetch}
      loading={loading}
      error={error}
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

      {tab === 'rules' && (
        <>
          <div className="flex flex-col sm:flex-row gap-2 mb-3">
            <div className="relative flex-1">
              <Search size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted" />
              <input
                value={q}
                onChange={(e) => resetPage(setQ)(e.target.value)}
                placeholder="Search title, rule ID, technique ID or name…"
                className={`${inputCls} pl-9`}
                aria-label="Search detection rules"
              />
            </div>
            <select
              value={source}
              onChange={(e) => resetPage(setSource)(e.target.value)}
              className={`${inputCls} sm:w-52`}
              aria-label="Rule source"
            >
              <option value="">All sources</option>
              {sourceOptions.map((s) => (
                <option key={s} value={s}>
                  {s} ({data?.counts.sources[s]})
                </option>
              ))}
            </select>
            <select
              value={severity}
              onChange={(e) => resetPage(setSeverity)(e.target.value)}
              className={`${inputCls} sm:w-36`}
              aria-label="Severity"
            >
              <option value="">All severities</option>
              {severityOptions.map((s) => (
                <option key={s} value={s}>
                  {s} ({data?.counts.severities[s]})
                </option>
              ))}
            </select>
          </div>
          <div className="flex flex-col sm:flex-row gap-2 mb-4">
            <select
              value={tactic}
              onChange={(e) => resetPage(setTactic)(e.target.value)}
              className={`${inputCls} sm:w-56`}
              aria-label="ATT&CK tactic"
            >
              <option value="">All ATT&amp;CK tactics</option>
              {tacticOptions.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
            <input
              value={technique}
              onChange={(e) => resetPage(setTechnique)(e.target.value)}
              placeholder="Technique ID (e.g. T1055.009)"
              className={`${inputCls} sm:w-64`}
              aria-label="ATT&CK technique ID"
            />
          </div>

          <div className="flex items-center justify-between gap-3 mb-3 flex-wrap">
            <p className="text-sm text-muted">
              {filtered.length.toLocaleString()} matching rule{filtered.length === 1 ? '' : 's'} · page {safePage + 1}{' '}
              of {pageCount.toLocaleString()}
            </p>
            <div className="flex items-center gap-2">
              <label htmlFor="rulehound-page-size" className="text-xs text-muted">
                Rows
              </label>
              <select
                id="rulehound-page-size"
                value={pageSize}
                onChange={(e) => {
                  setPageSize(Number(e.target.value));
                  setPage(0);
                }}
                className={`${inputCls} w-20 py-1`}
              >
                {PAGE_SIZES.map((n) => (
                  <option key={n} value={n}>
                    {n}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {pageItems.length > 0 && (
            <div className="mb-3">
              <AiSummaryCard
                surface="Rulehound Detection Catalog"
                dayKey={data?.syncedAt ? data.syncedAt.slice(0, 10) : undefined}
                requireAdmin={false}
                autoFetch={false}
                items={pageItems.slice(0, 20).map((r) => ({
                  title: r.title || r.id,
                  body: `${r.source} rule, ${r.severity} severity, ${r.platform}. Techniques: ${r.techniqueIds.join(', ')}.`,
                  source: r.source,
                }))}
              />
            </div>
          )}

          <div className="grid gap-2">
            {pageItems.map((r) => (
              <div key={r.id} className="surface-card p-3">
                <div className="flex items-start gap-2 flex-wrap">
                  <button
                    onClick={() => setSelected(r)}
                    className="text-left font-medium text-heading hover:text-brand-500"
                  >
                    {r.title || r.id}
                  </button>
                  <span
                    className={`text-[11px] font-bold px-2 py-0.5 rounded border ${SEVERITY_STYLES[severityKey(r.severity)]}`}
                  >
                    {r.severity}
                  </span>
                  <span className="text-[11px] text-muted px-2 py-0.5 rounded border border-line-1">{r.source}</span>
                  <span className="ml-auto flex items-center gap-2">
                    <PostAnalysisButton
                      compact
                      title={r.title || r.id}
                      description={`${r.source} detection rule (${r.id}), ${r.severity} severity on ${r.platform || 'unknown platform'}. MITRE techniques: ${r.techniqueIds.join(', ')}.`}
                      source={r.source}
                    />
                    {r.url && (
                      <a
                        href={r.url}
                        target="_blank"
                        rel="noreferrer"
                        className="text-muted hover:text-brand-500"
                        title="Open upstream rule"
                      >
                        <ExternalLink size={13} />
                      </a>
                    )}
                  </span>
                </div>
                <div className="flex flex-wrap gap-1 mt-2">
                  {r.techniqueIds.slice(0, 8).map((id, i) => (
                    <span
                      key={id}
                      className="text-[10px] font-mono text-muted px-1.5 py-0.5 rounded bg-surface-300"
                      title={r.techniqueNames[i]}
                    >
                      {id}
                    </span>
                  ))}
                  {r.tactics.slice(0, 4).map((t) => (
                    <span key={t.tactic} className="text-[10px] text-muted px-1.5 py-0.5 rounded border border-line-1">
                      {t.tactic}
                    </span>
                  ))}
                </div>
                <p className="text-xs text-muted mt-1">
                  {r.platform || 'no platform'} · created {fmtDate(r.created)}
                </p>
              </div>
            ))}
            {pageItems.length === 0 && !loading && (
              <div className="text-sm text-muted">
                <p>No rules match these filters.</p>
                <button
                  onClick={() => {
                    setQ('');
                    setSource('');
                    setSeverity('');
                    setTactic('');
                    setTechnique('');
                    setPage(0);
                  }}
                  className="mt-1 text-xs text-accent-text hover:underline"
                >
                  Clear all filters
                </button>
              </div>
            )}
          </div>

          {pageCount > 1 && (
            <div className="flex items-center justify-center gap-3 mt-5">
              <button
                onClick={() => setPage((p) => Math.max(0, p - 1))}
                disabled={safePage === 0}
                className="px-3 py-1.5 text-sm rounded-control border border-line-1 disabled:opacity-40"
              >
                Previous
              </button>
              <span className="text-sm text-muted">
                {safePage + 1} / {pageCount.toLocaleString()}
              </span>
              <button
                onClick={() => setPage((p) => Math.min(pageCount - 1, p + 1))}
                disabled={safePage >= pageCount - 1}
                className="px-3 py-1.5 text-sm rounded-control border border-line-1 disabled:opacity-40"
              >
                Next
              </button>
            </div>
          )}
        </>
      )}

      {tab === 'tactics' && (
        <div className="grid gap-2 sm:grid-cols-2">
          {(data?.tabs ?? []).map((t) => (
            <button
              key={t.gid}
              onClick={() => {
                setTactic(t.tactic);
                setTab('rules');
                setPage(0);
              }}
              className="surface-card p-3 text-left hover:border-brand-400 transition-colors"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-medium text-heading">{t.tactic}</span>
                <span className="font-mono text-xs text-muted">{t.tacticId ?? '—'}</span>
              </div>
              <p className="text-xs text-muted mt-1">{t.rows.toLocaleString()} tab rows</p>
            </button>
          ))}
        </div>
      )}

      {tab === 'sources' && (
        <div className="grid gap-2 sm:grid-cols-2">
          {(data?.ruleSources ?? []).map((s) => (
            <div key={s.name} className="surface-card p-3">
              <div className="flex items-center justify-between gap-2">
                <span className="font-medium text-heading">{s.name}</span>
                <span className="text-sm font-mono text-brand-500">{s.rules.toLocaleString()} unique rules</span>
              </div>
              {s.commit && <p className="text-xs text-muted mt-1 font-mono">upstream commit {s.commit}</p>}
            </div>
          ))}
        </div>
      )}

      {tab === 'about' && (
        <div className="surface-card p-4 space-y-3 text-sm text-muted">
          <p>{data?.about}</p>
          <p>
            Source:{' '}
            <a
              href={data?.sourceUrl}
              target="_blank"
              rel="noreferrer"
              className="text-brand-500 underline decoration-dotted"
            >
              Rulehound MITRE ATT&CK Detection Rules Catalog
            </a>
            . {data?.counts.tabRows?.toLocaleString()} tab rows de-duplicated to {data?.counts.rules?.toLocaleString()}{' '}
            unique rules across {data?.counts.techniques} ATT&amp;CK techniques.
          </p>
          <p className="flex items-start gap-2">
            <ShieldCheck size={15} className="mt-0.5 shrink-0" />
            {data?.license}
          </p>
          <p>
            Local mirror built {data?.builtAt} · sheet last synced {data?.syncedAt ?? '—'}.
          </p>
        </div>
      )}

      <Modal open={!!selected} onClose={() => setSelected(null)} title={selected?.title || 'Rule detail'}>
        {selected && (
          <div className="space-y-3 text-sm">
            <p className="font-mono text-xs text-muted break-all">{selected.id}</p>
            <div className="flex flex-wrap gap-2">
              <span className="text-xs px-2 py-0.5 rounded border border-line-1">{selected.source}</span>
              <span className={`text-xs px-2 py-0.5 rounded border ${SEVERITY_STYLES[severityKey(selected.severity)]}`}>
                {selected.severity}
              </span>
              <span className="text-xs px-2 py-0.5 rounded border border-line-1">
                {selected.platform || 'unknown platform'}
              </span>
            </div>
            <div>
              <p className="text-xs font-semibold text-heading mb-1">ATT&amp;CK techniques</p>
              <div className="flex flex-wrap gap-1">
                {selected.techniqueIds.map((id, i) => (
                  <span key={id} className="text-[11px] font-mono px-1.5 py-0.5 rounded bg-surface-300">
                    {id} — {selected.techniqueNames[i] ?? ''}
                  </span>
                ))}
                {selected.techniqueIds.length === 0 && <span className="text-xs text-muted">None mapped</span>}
              </div>
            </div>
            <div>
              <p className="text-xs font-semibold text-heading mb-1">Tactics</p>
              <p className="text-xs text-muted">
                {selected.tactics.map((t) => `${t.tactic}${t.tacticId ? ` (${t.tacticId})` : ''}`).join(' · ') ||
                  'Unmapped'}
              </p>
            </div>
            <p className="text-xs text-muted">
              Created {fmtDate(selected.created)} · ingested {selected.ingestedAt ?? '—'}
            </p>
            {selected.url && (
              <a
                href={selected.url}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1 text-brand-500"
              >
                Open rule source <ExternalLink size={13} />
              </a>
            )}
          </div>
        )}
      </Modal>
    </DataPageLayout>
  );
}
