import { useApiData } from '../../hooks/useApiData';
import { DataPageLayout } from '../../components/DataPageLayout';
import { StatCards } from '../../components/ui/StatCards';
import { TrendingUp, Shield, Target, TrendingDown, Minus } from 'lucide-react';
import { AiSummaryCard } from '../../components/intel/AiSummaryCard';
import { PostAnalysisButton } from '../../components/threatintel/PostAnalysisButton';

interface ThreatForecast {
  threat_type: string;
  probability: number;
  timeframe: string;
  basis: string[];
  confidence: 'high' | 'medium' | 'low';
  indicators_to_watch: string[];
}

interface SectorRisk {
  sector: string;
  current_risk: number;
  trend: 'increasing' | 'stable' | 'decreasing';
  top_threats: string[];
  rationale: string;
  recommendations: string[];
}

interface PredictiveReport {
  generated_at: string;
  forecasts: ThreatForecast[];
  sector_risks: SectorRisk[];
  executive_summary: string;
}

const CONFIDENCE_BADGE: Record<string, string> = {
  high: 'bg-emerald-100 text-emerald-800 dark:bg-emerald-900/30 dark:text-emerald-300',
  medium: 'bg-amber-100 text-amber-800 dark:bg-amber-900/30 dark:text-amber-300',
  low: 'bg-slate-100 text-slate-600 dark:bg-surface-300 dark:text-muted',
};

const TREND_ICON: Record<string, JSX.Element> = {
  increasing: <TrendingUp size={14} className="text-rose-500" />,
  decreasing: <TrendingDown size={14} className="text-emerald-500" />,
  stable: <Minus size={14} className="text-muted" />,
};

const RISK_BAR_COLOR: Record<string, string> = {
  increasing: 'bg-severity-critical',
  stable: 'bg-severity-medium',
  decreasing: 'bg-emerald-500',
};

export default function PredictiveIntel(): JSX.Element {
  const { data, loading, error, refetch } = useApiData<PredictiveReport>('/api/v1/threat-intel/predictive/report', {
    initial: { forecasts: [], sector_risks: [], generated_at: '', executive_summary: '' },
  });

  const forecasts = data?.forecasts ?? [];
  const sectorRisks = data?.sector_risks ?? [];
  const summary = data?.executive_summary ?? '';

  const highCount = forecasts.filter((f) => f.confidence === 'high').length;
  const avgProbability =
    forecasts.length > 0 ? Math.round(forecasts.reduce((s, f) => s + f.probability, 0) / forecasts.length) : 0;
  const highRiskSectors = sectorRisks.filter((s) => s.current_risk >= 60).length;

  return (
    <DataPageLayout
      backTo="/threatintel"
      icon={<TrendingUp size={28} />}
      title="Predictive Intelligence"
      description="AI-driven threat forecasting based on current intelligence trends."
      loading={loading && forecasts.length === 0}
      error={error}
      onRetry={refetch}
      empty={!loading && forecasts.length === 0 && sectorRisks.length === 0}
      emptyMessage="No predictive data available yet."
      emptyIcon={<TrendingUp size={32} className="text-inverted dark:text-muted" />}
    >
      {summary && (
        <div className="rounded-xl border border-line-1 bg-gradient-to-br from-rose-500/5 to-rose-500/10 dark:from-rose-500/10 dark:to-rose-500/5 p-5 mb-6">
          <div className="text-xs font-mono uppercase tracking-wider text-muted mb-2">Executive Summary</div>
          <p className="text-sm text-body leading-relaxed">{summary}</p>
        </div>
      )}

      <StatCards
        cards={[
          { label: 'Active Forecasts', value: forecasts.length, icon: <TrendingUp size={16} /> },
          {
            label: 'High Confidence',
            value: highCount,
            icon: <Shield size={16} />,
            color: 'text-emerald-600 dark:text-emerald-400',
          },
          { label: 'Avg Probability', value: `${avgProbability}%`, color: 'text-rose-600 dark:text-rose-400' },
          {
            label: 'High-Risk Sectors',
            value: highRiskSectors,
            icon: <Target size={16} />,
            color: 'text-rose-600 dark:text-rose-400',
          },
        ]}
      />

      {(forecasts.length > 0 || sectorRisks.length > 0) && (
        <div className="mt-6">
          <AiSummaryCard
            surface="Predictive Intelligence"
            dayKey={data?.generated_at ? data.generated_at.slice(0, 10) : undefined}
            requireAdmin={false}
            autoFetch={false}
            items={[
              ...forecasts.map((f) => ({
                title: f.threat_type.replace(/_/g, ' '),
                body: `${f.probability}% probability over ${f.timeframe} (${f.confidence} confidence). ${f.basis.join('; ')}`,
                source: 'Predictive Intelligence',
              })),
              ...sectorRisks.map((s) => ({
                title: s.sector,
                body: `Risk ${s.current_risk}, trend ${s.trend}. ${s.rationale}`,
                source: 'Predictive Intelligence',
              })),
            ].slice(0, 20)}
          />
        </div>
      )}

      {/* Sector Risks */}
      {sectorRisks.length > 0 && (
        <div className="mt-8">
          <h2 className="text-lg font-display font-bold mb-4">Sector Risk Assessment</h2>
          <div className="grid gap-4 sm:grid-cols-2">
            {sectorRisks.map((s, i) => (
              <div key={i} className="surface-card-faint shadow-e1 p-5">
                <div className="flex items-center justify-between mb-3">
                  <div className="flex items-center gap-2">
                    <h3 className="font-display font-bold text-sm capitalize">{s.sector}</h3>
                    <span className="flex items-center gap-1 text-xs text-muted">
                      {TREND_ICON[s.trend]}
                      {s.trend}
                    </span>
                  </div>
                  <span className="flex items-center gap-2">
                    <PostAnalysisButton
                      compact
                      title={s.sector}
                      description={`${s.rationale} Top threats: ${s.top_threats.join(', ')}.`}
                      source="Predictive Intelligence"
                    />
                    <span className="text-lg font-display font-bold text-heading">{s.current_risk}</span>
                  </span>
                </div>
                <div className="w-full bg-track rounded-full h-2 mb-3">
                  <div
                    className={`h-2 rounded-full ${RISK_BAR_COLOR[s.trend]}`}
                    style={{ width: `${s.current_risk}%` }}
                  />
                </div>
                <div className="flex flex-wrap gap-1 mb-2">
                  {s.top_threats.map((t, j) => (
                    <span key={j} className="text-micro font-mono px-1.5 py-0.5 rounded bg-surface-300 text-muted">
                      {t.replace(/_/g, ' ')}
                    </span>
                  ))}
                </div>
                <p className="text-mini text-muted leading-relaxed">{s.rationale}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Threat Forecasts */}
      {forecasts.length > 0 && (
        <div className="mt-8">
          <h2 className="text-lg font-display font-bold mb-4">Threat Forecasts</h2>
          <div className="space-y-4">
            {forecasts.map((f, i) => (
              <div key={i} className="surface-card-faint shadow-e1 p-5">
                <div className="flex items-start justify-between mb-3">
                  <div>
                    <h3 className="font-display font-bold text-sm capitalize">{f.threat_type.replace(/_/g, ' ')}</h3>
                    <div className="flex items-center gap-2 mt-1">
                      <span className="text-micro font-mono text-muted">{f.timeframe}</span>
                      <span className={`text-micro font-mono px-1.5 py-0.5 rounded ${CONFIDENCE_BADGE[f.confidence]}`}>
                        {f.confidence}
                      </span>
                    </div>
                  </div>
                  <div className="flex flex-col items-end gap-1">
                    <div className="text-2xl font-display font-bold text-rose-600 dark:text-rose-400">
                      {f.probability}%
                    </div>
                    <div className="text-micro font-mono text-muted">probability</div>
                    <PostAnalysisButton
                      compact
                      title={f.threat_type.replace(/_/g, ' ')}
                      description={`${f.probability}% probability over ${f.timeframe} (${f.confidence} confidence). Basis: ${f.basis.join('; ')}. Indicators to watch: ${f.indicators_to_watch.join(', ')}.`}
                      source="Predictive Intelligence"
                    />
                  </div>
                </div>
                <div className="w-full bg-track rounded-full h-2 mb-3">
                  <div className="bg-rose-500 h-2 rounded-full" style={{ width: `${f.probability}%` }} />
                </div>
                {f.basis && f.basis.length > 0 && (
                  <div className="mb-2">
                    <div className="text-micro font-mono uppercase tracking-wider text-muted mb-1">Basis</div>
                    <ul className="space-y-0.5">
                      {f.basis.map((b, j) => (
                        <li key={j} className="text-xs text-muted flex items-start gap-1.5">
                          <span className="mt-1">•</span> {b}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
                {f.indicators_to_watch && f.indicators_to_watch.length > 0 && (
                  <div className="mb-2">
                    <div className="text-micro font-mono uppercase tracking-wider text-muted mb-1">
                      Indicators to Watch
                    </div>
                    <div className="flex flex-wrap gap-1">
                      {f.indicators_to_watch.map((ind, j) => (
                        <span
                          key={j}
                          className="text-micro font-mono px-1.5 py-0.5 rounded border border-line-1 text-muted"
                        >
                          {ind}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </DataPageLayout>
  );
}
