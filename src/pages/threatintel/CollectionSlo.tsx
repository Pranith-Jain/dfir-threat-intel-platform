import { useEffect, useState } from 'react';
import { DataPageLayout } from '../../components/DataPageLayout';
import { AiSummaryCard } from '../../components/intel/AiSummaryCard';
import { PostAnalysisButton } from '../../components/threatintel/PostAnalysisButton';
import { DataTable, type DataTableColumn } from '../../components/ui/DataTable';
import { Activity, AlertTriangle, CheckCircle2, HelpCircle, Clock } from 'lucide-react';

interface CollectorSlo {
  id: string;
  label: string;
  page_path: string;
  api_path: string;
  status: 'ok' | 'degraded' | 'down' | 'cold' | 'healthy';
  reason: string;
  reliability?: string;
  category?: string;
  description?: string;
  upstream_age_s?: number;
  metrics?: Record<string, number>;
}
interface SloResponse {
  total_sources: number;
  healthy: number;
  degraded: number;
  down: number;
  cold: number;
  overall: string;
  rows: CollectorSlo[];
}

const STATUS_STYLES: Record<string, string> = {
  healthy: 'text-emerald-600 bg-emerald-50 dark:bg-emerald-950/20 border-emerald-300 dark:border-emerald-900',
  ok: 'text-emerald-600 bg-emerald-50 dark:bg-emerald-950/20 border-emerald-300 dark:border-emerald-900',
  degraded: 'text-amber-600 bg-amber-50 dark:bg-amber-950/20 border-amber-300 dark:border-amber-900',
  down: 'text-rose-600 bg-rose-50 dark:bg-rose-950/20 border-rose-300 dark:border-rose-900',
  cold: 'text-slate-500 bg-slate-50 dark:bg-surface-200 border-slate-300 dark:border-line-1',
  unknown: 'text-slate-500 bg-slate-50 dark:bg-surface-200 border-slate-300 dark:border-line-1',
};

const RELIABILITY_BADGE: Record<string, string> = {
  A: 'bg-emerald-100 dark:bg-emerald-900/30 text-emerald-700 dark:text-emerald-300',
  B: 'bg-blue-100 dark:bg-blue-900/30 text-brand-700 dark:text-brand-300',
  C: 'bg-amber-100 dark:bg-amber-900/30 text-amber-700 dark:text-amber-300',
  D: 'bg-orange-100 dark:bg-orange-900/30 text-orange-700 dark:text-orange-300',
  E: 'bg-rose-100 dark:bg-rose-900/30 text-rose-700 dark:text-rose-300',
  F: 'bg-slate-100 dark:bg-surface-300 text-slate-500',
};

export default function CollectionSlo(): JSX.Element {
  const [data, setData] = useState<SloResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState<string | null>(null);

  useEffect(() => {
    const ctrl = new AbortController();
    fetch('/api/v1/threat-intel/collection-slo', {
      signal: AbortSignal.any([ctrl.signal, AbortSignal.timeout(15_000)]),
    })
      .then((r) => {
        if (ctrl.signal.aborted) return;
        return r.json() as Promise<SloResponse>;
      })
      .then((d) => {
        if (!ctrl.signal.aborted && d) setData(d);
      })
      .catch((e) => {
        if (!ctrl.signal.aborted) setError(e.message);
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setLoading(false);
      });
    return () => ctrl.abort();
  }, []);

  const sources = data?.rows ?? [];
  const filtered = filter ? sources.filter((s) => s.status === filter) : sources;

  function statusToDisplay(s: string): string {
    if (s === 'ok') return 'healthy';
    if (s === 'cold') return 'unknown';
    return s;
  }

  return (
    <DataPageLayout
      title="Collection SLO"
      icon={<Activity size={28} />}
      backTo="/threatintel"
      description="Live health status of every intelligence collector, source, and feed. Green = data flowing within 6h SLA."
      loading={loading}
      error={error}
    >
      {data && (
        <>
          {/* Down-source alert banner */}
          {data.down > 0 && (
            <div className="mb-6 rounded-xl border border-rose-200 dark:border-rose-900 bg-rose-50 dark:bg-rose-950/20 p-4">
              <div className="flex items-center gap-2 text-rose-700 dark:text-rose-300 text-xs font-medium mb-2">
                <AlertTriangle size={14} />
                {data.down} collector(s) down - intelligence gap detected
              </div>
              <div className="space-y-1">
                {data.rows
                  .filter((s) => s.status === 'down')
                  .map((s) => (
                    <p key={s.id} className="text-mini text-body">
                      <span className="font-mono">{s.label}</span> - {s.reason}
                    </p>
                  ))}
              </div>
            </div>
          )}

          {data.degraded > 0 && (
            <div className="mb-6 rounded-xl border border-amber-200 dark:border-amber-900 bg-amber-50 dark:bg-amber-950/20 p-4">
              <div className="flex items-center gap-2 text-amber-700 dark:text-amber-300 text-xs font-medium mb-1">
                <Clock size={14} />
                {data.degraded} collector(s) degraded - stale data
              </div>
            </div>
          )}

          {/* KPI row */}
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 mb-6">
            {[
              { label: 'Total sources', value: data.total_sources, icon: Activity, color: '' },
              {
                label: 'Healthy',
                value: data.healthy,
                icon: CheckCircle2,
                color: 'text-emerald-500',
                onClick: () => setFilter(filter === 'ok' ? null : 'ok'),
                selected: filter === 'ok',
              },
              {
                label: 'Degraded',
                value: data.degraded,
                icon: Clock,
                color: 'text-amber-500',
                onClick: () => setFilter(filter === 'degraded' ? null : 'degraded'),
                selected: filter === 'degraded',
              },
              {
                label: 'Down',
                value: data.down,
                icon: AlertTriangle,
                color: 'text-rose-500',
                onClick: () => setFilter(filter === 'down' ? null : 'down'),
                selected: filter === 'down',
              },
              {
                label: 'Cold / Unknown',
                value: data.cold,
                icon: HelpCircle,
                color: 'text-muted',
                onClick: () => setFilter(filter === 'cold' ? null : 'cold'),
                selected: filter === 'cold',
              },
            ].map((k) => {
              const Icon = k.icon;
              return (
                <button
                  key={k.label}
                  type="button"
                  onClick={k.onClick}
                  className={`rounded-xl border p-4 text-left transition-colors ${k.selected ? 'border-rose-500/50 bg-rose-500/5' : 'border-line-1 bg-white dark:bg-surface-200 hover:border-rose-500/30'}`}
                >
                  <div className="flex items-center gap-1.5 text-mini font-mono text-muted mb-1">
                    <Icon size={12} className={k.color} /> {k.label}
                  </div>
                  <p className={`text-2xl font-bold font-display ${k.color}`}>{k.value}</p>
                </button>
              );
            })}
          </div>

          {filtered.length > 0 && (
            <div className="mb-4">
              <AiSummaryCard
                surface="Collection SLO"
                requireAdmin={false}
                autoFetch={false}
                items={filtered.slice(0, 20).map((s) => ({
                  title: s.label,
                  body: `${s.status} - ${s.reason}`,
                  source: s.category ?? 'Collection SLO',
                }))}
              />
            </div>
          )}

          {/* Source table */}
          <div className="surface-card overflow-hidden">
            <div className="overflow-x-auto">
              <DataTable
                columns={
                  [
                    {
                      key: 'source',
                      header: 'Source',
                      sortValue: (s: CollectorSlo) => s.label,
                      render: (s) => (
                        <div>
                          <div className="text-sm font-medium">{s.label}</div>
                          <div className="text-mini font-mono text-muted">{s.id}</div>
                        </div>
                      ),
                    },
                    {
                      key: 'rel',
                      header: 'Rel.',
                      sortValue: (s: CollectorSlo) => s.reliability ?? '',
                      render: (s) => (
                        <span
                          className={`text-micro font-mono px-1.5 py-0.5 rounded ${RELIABILITY_BADGE[s.reliability ?? ''] ?? ''}`}
                        >
                          {s.reliability ?? '-'}
                        </span>
                      ),
                    },
                    {
                      key: 'category',
                      header: 'Category',
                      sortValue: (s: CollectorSlo) => s.category ?? '',
                      render: (s) => <span className="text-mini font-mono text-muted">{s.category ?? '-'}</span>,
                    },
                    {
                      key: 'status',
                      header: 'Status',
                      sortValue: (s: CollectorSlo) => s.status,
                      render: (s) => (
                        <span
                          className={`text-micro font-mono px-2 py-0.5 rounded border ${STATUS_STYLES[s.status] ?? ''}`}
                        >
                          {statusToDisplay(s.status)}
                        </span>
                      ),
                    },
                    {
                      key: 'age',
                      header: 'Age',
                      align: 'right',
                      sortValue: (s: CollectorSlo) => s.upstream_age_s ?? 0,
                      render: (s) => (
                        <span className="text-mini font-mono text-muted">
                          {s.upstream_age_s !== undefined ? `${Math.round(s.upstream_age_s / 3600)}h` : '-'}
                        </span>
                      ),
                    },
                    {
                      key: 'uptime',
                      header: 'Uptime',
                      align: 'right',
                      render: (s) => (
                        <span
                          className={`text-mini font-mono ${s.metrics?.sources_ok !== undefined ? 'text-emerald-500' : 'text-muted'}`}
                        >
                          {s.metrics?.sources_ok ?? '-'}
                        </span>
                      ),
                    },
                    {
                      key: 'analyze',
                      header: '',
                      sortValue: (s: CollectorSlo) => s.label,
                      render: (s) => (
                        <PostAnalysisButton
                          compact
                          title={s.label}
                          description={`${s.status} - ${s.reason}`}
                          source={s.category ?? 'Collection SLO'}
                        />
                      ),
                    },
                  ] as DataTableColumn<CollectorSlo>[]
                }
                rows={filtered}
                rowKey={(s) => s.id}
                rowClassName={() => 'hover:bg-slate-50 dark:hover:bg-surface-200/30'}
              />
            </div>
          </div>
        </>
      )}
    </DataPageLayout>
  );
}
