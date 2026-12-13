import { useEffect, useRef, useState } from 'react';
import { FileText, Search, Users } from 'lucide-react';
import { IocChip } from '../../components/dfir/IocChip';
import { DataPageLayout } from '../../components/DataPageLayout';
import { AiSummaryCard } from '../../components/intel/AiSummaryCard';
import { PostAnalysisButton } from '../../components/threatintel/PostAnalysisButton';
import { DataTable, type DataTableColumn } from '../../components/ui/DataTable';

interface TrailFile {
  name: string;
  path: string;
  size: number;
  actors: string[];
}

interface MaltrailResponse {
  ok: boolean;
  total: number;
  files: TrailFile[];
}

interface TrailContent {
  ok: boolean;
  filename: string;
  actors: string[];
  total_iocs: number;
  by_type: Record<string, number>;
  iocs: Array<{ value: string; type: string }>;
  truncated: boolean;
}

export default function MaltrailTrails(): JSX.Element {
  const [files, setFiles] = useState<TrailFile[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [content, setContent] = useState<TrailContent | null>(null);
  const [contentLoading, setContentLoading] = useState(false);
  const reqRef = useRef<string | null>(null);

  useEffect(() => {
    const ac = new AbortController();
    fetch('/api/v1/maltrail/list', { signal: AbortSignal.any([ac.signal, AbortSignal.timeout(15_000)]) })
      .then((r) => (r.ok ? r.json() : Promise.reject(String(r.status))))
      .then((d: MaltrailResponse) => {
        if (d.ok) setFiles(d.files);
        else setError('Failed to load trail list');
      })
      .catch((e: unknown) => {
        if ((e as Error).name !== 'AbortError') setError(String(e));
      })
      .finally(() => {
        setLoading(false);
      });
    return () => ac.abort();
  }, []);

  const fetchTrail = (name: string) => {
    reqRef.current = name;
    setSelected(name);
    setContent(null);
    setContentLoading(true);
    fetch(`/api/v1/maltrail/fetch?trail=${encodeURIComponent(name)}`)
      .then((r) => (r.ok ? r.json() : Promise.reject(String(r.status))))
      .then((d: TrailContent) => {
        if (reqRef.current !== name) return; // stale response, a newer trail was clicked
        if (d.ok) setContent(d);
      })
      .catch(() => {
        /* silent */
      })
      .finally(() => {
        if (reqRef.current === name) setContentLoading(false);
      });
  };

  return (
    <DataPageLayout
      backTo="/threatintel"
      icon={<Users size={28} />}
      title="Maltrail APT Trails"
      maxWidthClass="max-w-6xl"
      loading={loading}
      error={error}
      headerExtra={
        <p className="text-sm font-mono text-muted max-w-3xl">
          Curated APT IOC trail files from{' '}
          <a
            href="https://github.com/stamparm/maltrail"
            target="_blank"
            rel="noopener noreferrer"
            className="text-rose-600 dark:text-rose-400 hover:underline transition-colors"
          >
            stamparm/maltrail
          </a>{' '}
          - per-actor indicator lists maintained by Miroslav Stampar. Each file contains known IPs, domains, and hashes
          associated with a specific APT group.
        </p>
      }
    >
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Sidebar - trail file list */}
        <div className="lg:col-span-1">
          <div className="surface-card p-4">
            <h2 className="font-display font-semibold text-sm mb-3 flex items-center gap-2">
              <FileText size={15} className="text-rose-600 dark:text-rose-400" />
              Trail files ({files?.length ?? '…'})
            </h2>
            {files && files.length > 0 && (
              <div className="mb-3">
                <AiSummaryCard
                  surface="Maltrail APT Trails"
                  requireAdmin={false}
                  autoFetch={false}
                  items={files.slice(0, 20).map((f) => ({
                    title: f.name.replace(/\.txt$/i, ''),
                    body: `${f.actors?.join(', ') ?? ''} · ${(f.size / 1024).toFixed(1)} KB`,
                    source: 'Maltrail trails',
                  }))}
                />
              </div>
            )}
            {files && (
              <div className="space-y-1 max-h-[70vh] overflow-y-auto">
                {files.map((f) => (
                  <div key={f.name} className="flex items-center gap-1">
                    <button
                      type="button"
                      onClick={() => fetchTrail(f.name)}
                      className={`flex-1 min-w-0 text-left px-2.5 py-2 rounded text-xs font-mono transition-colors truncate ${
                        selected === f.name
                          ? 'bg-rose-500/10 border border-rose-500/30 text-rose-700 dark:text-rose-300'
                          : 'hover:bg-slate-100 dark:hover:bg-input-200 border border-transparent text-muted'
                      }`}
                    >
                      <div className="font-semibold truncate">{f.name.replace(/\.txt$/i, '')}</div>
                      <div className="text-micro text-muted mt-0.5">
                        {f.actors?.[0] ?? '-'} · {(f.size / 1024).toFixed(1)} KB
                      </div>
                    </button>
                    <PostAnalysisButton
                      compact
                      title={f.name.replace(/\.txt$/i, '')}
                      description={`${f.actors?.join(', ') ?? ''} · ${(f.size / 1024).toFixed(1)} KB`}
                      source="Maltrail trails"
                    />
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Main - trail content */}
        <div className="lg:col-span-2">
          {!selected && !contentLoading && (
            <div className="surface-card p-8 text-center">
              <Search size={32} className="mx-auto text-inverted mb-3" />
              <p className="text-sm font-mono text-muted">Select a trail file from the list to view its IOCs.</p>
            </div>
          )}

          {contentLoading && (
            <div className="surface-card p-8 text-center">
              <p role="status" aria-live="polite" className="text-xs font-mono text-muted animate-pulse">
                fetching trail file…
              </p>
            </div>
          )}

          {content && (
            <div className="surface-card">
              <div className="p-4 border-b border-line-1">
                <div className="flex items-center justify-between gap-3">
                  <h2 className="font-display font-semibold text-base">{content.filename}</h2>
                  <div className="flex items-center gap-3 text-mini font-mono text-muted">
                    <span>{content.total_iocs} IOCs</span>
                    {Object.entries(content.by_type).map(([t, c]) => (
                      <span key={t} className="text-micro uppercase">
                        {t}: {c}
                      </span>
                    ))}
                  </div>
                </div>
                <div className="flex items-center gap-2 mt-2">
                  <span className="text-mini font-mono text-muted">Actors: {content.actors.join(', ')}</span>
                </div>
                {content.truncated && (
                  <p className="text-mini font-mono text-amber-600 dark:text-amber-400 mt-2">
                    Showing first 5000 IOCs - file contains more.
                  </p>
                )}
              </div>
              <div className="max-h-[65vh] overflow-auto">
                <DataTable
                  columns={
                    [
                      {
                        key: 'value',
                        header: 'Value',
                        sortValue: (ioc: (typeof content.iocs)[number]) => ioc.value,
                        render: (ioc) => (
                          <IocChip value={ioc.value} bare size="sm" pivots={false} className="min-w-0" />
                        ),
                      },
                      {
                        key: 'type',
                        header: 'Type',
                        sortValue: (ioc: (typeof content.iocs)[number]) => ioc.type,
                        render: (ioc) => (
                          <span className="text-micro uppercase bg-surface-300 text-muted rounded px-1 py-0.5">
                            {ioc.type}
                          </span>
                        ),
                      },
                    ] as DataTableColumn<(typeof content.iocs)[number]>[]
                  }
                  rows={content.iocs}
                  rowKey={(ioc, i) => `${ioc.value}-${i}`}
                  rowClassName={() => 'font-mono text-meta hover:bg-slate-50 dark:hover:bg-input-200'}
                />
              </div>
            </div>
          )}
        </div>
      </div>
    </DataPageLayout>
  );
}
