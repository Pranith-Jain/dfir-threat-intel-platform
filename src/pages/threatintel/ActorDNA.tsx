import { logCatch } from '../../lib/log';
import { useState, useEffect, useRef } from 'react';
import { DataPageLayout } from '../../components/DataPageLayout';
import { Dna, Search, Loader2, Users, ChevronRight, ChevronDown } from 'lucide-react';
import { AiSummaryCard } from '../../components/intel/AiSummaryCard';
import { PostAnalysisButton } from '../../components/threatintel/PostAnalysisButton';

interface ActorDNA {
  actor_id: string;
  actor_name: string;
  aliases: string[];
  ttp_signature: {
    preferred_initial_access: string[];
    preferred_execution: string[];
    persistence_patterns: string[];
    evasion_techniques: string[];
    c2_channels: string[];
    tooling_preferences: string[];
    opsec_patterns: string[];
  };
  infrastructure_dna: {
    hosting_preferences: string[];
    domain_patterns: string[];
    ssl_patterns: string[];
    dns_patterns: string[];
    ip_range_preferences: string[];
  };
  operational_tempo: {
    active_hours_utc: [number, number];
    active_days: string[];
    campaign_duration_avg_days: number;
    dwell_time_avg_days: number;
    seasonal_pattern: string;
    response_time_hours: number;
  };
  victimology: {
    preferred_sectors: string[];
    preferred_regions: string[];
    organization_size: string;
    data_types_targeted: string[];
    ransom_range: string;
  };
  first_seen: string;
  last_seen: string;
  confidence: number;
  sources: string[];
}

interface DNAMatch {
  actor_id: string;
  actor_name: string;
  match_score: number;
  matching_signals: Array<{ signal_type: string; description: string; weight: number }>;
  confidence: number;
}

export default function ActorDNA(): JSX.Element {
  const [actors, setActors] = useState<Array<{ actor_id: string; actor_name: string; aliases: string[] }>>([]);
  const [selectedActor, setSelectedActor] = useState<ActorDNA | null>(null);
  const [matchMode, setMatchMode] = useState(false);
  const [ttpsInput, setTtpsInput] = useState('');
  const [matches, setMatches] = useState<DNAMatch[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [expandedSections, setExpandedSections] = useState<Set<string>>(new Set(['ttp', 'victimology']));

  const actorsRef = useRef<AbortController | null>(null);
  const dnaRef = useRef<AbortController | null>(null);
  const matchRef = useRef<AbortController | null>(null);

  useEffect(() => {
    fetchActors();
    return () => {
      actorsRef.current?.abort();
    };
  }, []);

  const fetchActors = async () => {
    actorsRef.current?.abort();
    const ctrl = new AbortController();
    actorsRef.current = ctrl;
    try {
      const res = await fetch('/api/v1/threat-intel/actor-dna', {
        signal: AbortSignal.any([ctrl.signal, AbortSignal.timeout(15_000)]),
      });
      if (ctrl.signal.aborted) return;
      if (!res.ok) throw new Error(`actor list failed (${res.status})`);
      const data = await res.json();
      setActors(data.actors ?? []);
      setError(null);
    } catch (err) {
      logCatch(err);
      if (ctrl.signal.aborted) return;
      setError((err as Error).message);
    }
  };

  const fetchActorDNA = async (actorId: string) => {
    dnaRef.current?.abort();
    const ctrl = new AbortController();
    dnaRef.current = ctrl;
    setLoading(true);
    try {
      const res = await fetch(`/api/v1/threat-intel/actor-dna/${actorId}`, {
        signal: AbortSignal.any([ctrl.signal, AbortSignal.timeout(15_000)]),
      });
      if (ctrl.signal.aborted) return;
      if (!res.ok) throw new Error(`actor DNA unavailable (HTTP ${res.status})`);
      const data = await res.json();
      if (!data || typeof data !== 'object' || !data.ttp_signature) {
        throw new Error('actor DNA response was malformed');
      }
      setSelectedActor(data);
      setError(null);
    } catch (err) {
      logCatch(err);
      if (ctrl.signal.aborted) return;
      setError((err as Error).message);
      setSelectedActor(null);
    } finally {
      if (!ctrl.signal.aborted) setLoading(false);
    }
  };

  const matchTTPs = async () => {
    if (!ttpsInput.trim()) return;
    matchRef.current?.abort();
    const ctrl = new AbortController();
    matchRef.current = ctrl;
    setLoading(true);
    setMatches([]);
    try {
      const ttps = ttpsInput
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await fetch('/api/v1/threat-intel/actor-dna/match', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ttps }),
        signal: AbortSignal.any([ctrl.signal, AbortSignal.timeout(30_000)]),
      });
      if (ctrl.signal.aborted) return;
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      setMatches(data.matches ?? []);
      setError(null);
    } catch (err) {
      logCatch(err);
      if (ctrl.signal.aborted) return;
      setError((err as Error).message);
    } finally {
      if (!ctrl.signal.aborted) setLoading(false);
    }
  };

  const toggleSection = (section: string) => {
    setExpandedSections((prev) => {
      const next = new Set(prev);
      if (next.has(section)) next.delete(section);
      else next.add(section);
      return next;
    });
  };

  return (
    <DataPageLayout
      backTo="/threatintel"
      icon={<Dna className="w-8 h-8" />}
      title="Threat Actor Behavioral DNA"
      description="Fingerprint actors by behavior, not just tools"
      maxWidthClass="max-w-5xl"
    >
      {/* Mode Toggle */}
      {error && (
        <p role="alert" className="text-sm font-mono text-rose-600 dark:text-rose-400 mb-4">
          {error}
        </p>
      )}
      <div className="flex gap-2 mb-6">
        <button
          type="button"
          onClick={() => setMatchMode(false)}
          className={`px-4 py-2 rounded-xl text-sm font-medium transition-colors ${
            !matchMode
              ? 'bg-rose-600 text-white'
              : 'bg-slate-100 dark:bg-surface-300 text-body hover:bg-slate-200 dark:hover:bg-surface-300'
          }`}
        >
          <Users className="w-4 h-4 inline mr-2" />
          Actor Profiles
        </button>
        <button
          type="button"
          onClick={() => setMatchMode(true)}
          className={`px-4 py-2 rounded-xl text-sm font-medium transition-colors ${
            matchMode
              ? 'bg-rose-600 text-white'
              : 'bg-slate-100 dark:bg-surface-300 text-body hover:bg-slate-200 dark:hover:bg-surface-300'
          }`}
        >
          <Dna className="w-4 h-4 inline mr-2" />
          DNA Matching
        </button>
      </div>

      {/* DNA Matching Mode */}
      {matchMode && (
        <div className="bg-surface-100/40 rounded-xl border border-line-1 p-6 mb-6">
          <h2 className="font-semibold mb-4">Match TTPs to Actor DNA</h2>
          <div className="flex gap-2">
            <input
              type="text"
              value={ttpsInput}
              onChange={(e) => setTtpsInput(e.target.value)}
              placeholder="Enter TTPs (comma-separated): spearphishing, powershell, cobalt_strike"
              className="flex-1 bg-surface-100/40 border border-line-2 rounded-xl px-4 py-2.5 text-sm text-heading placeholder-slate-500 focus:outline-none focus-visible:ring-2 focus-visible:ring-rose-500 focus:border-rose-500"
            />
            <button
              type="button"
              onClick={() => void matchTTPs()}
              disabled={loading}
              className="px-6 py-2.5 bg-rose-600 hover:bg-rose-500 disabled:opacity-40 disabled:cursor-not-allowed rounded-xl text-sm font-medium text-on-fill transition-colors flex items-center gap-2"
            >
              {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Search className="w-4 h-4" />}
              Match
            </button>
          </div>

          {matches.length > 0 && (
            <div className="mt-4 space-y-3">
              <h3 className="text-sm font-medium text-muted">Matches ({matches.length})</h3>
              {matches.map((match) => (
                <div key={match.actor_id} className="bg-surface-200 rounded-xl p-4">
                  <div className="flex items-center justify-between mb-2">
                    <span className="font-medium">{match.actor_name}</span>
                    <span className="flex items-center gap-2">
                      <span className="text-sm px-2 py-0.5 bg-rose-500/20 text-rose-600 dark:text-rose-400 rounded">
                        {match.match_score}% match
                      </span>
                      <PostAnalysisButton
                        compact
                        title={match.actor_name}
                        description={match.matching_signals.map((s) => s.description).join(', ')}
                        source="Actor DNA"
                      />
                    </span>
                  </div>
                  <div className="space-y-1">
                    {match.matching_signals.map((signal) => (
                      <div key={signal.description} className="text-xs text-muted">
                        • {signal.description}
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {actors.length > 0 && (
        <div className="mb-4">
          <AiSummaryCard
            surface="Threat Actor Behavioral DNA"
            requireAdmin={false}
            autoFetch={false}
            items={actors.slice(0, 20).map((a) => ({
              title: a.actor_name,
              body: a.aliases.join(', '),
              source: 'Actor DNA',
            }))}
          />
        </div>
      )}

      {/* Actor List + Detail */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Actor List */}
        <div className="bg-surface-100/40 rounded-xl border border-line-1 p-4">
          <h2 className="font-semibold mb-4">Known Threat Actors ({actors.length})</h2>
          <div className="space-y-2">
            {actors.map((actor) => (
              <button
                type="button"
                key={actor.actor_id}
                onClick={() => fetchActorDNA(actor.actor_id)}
                className={`w-full text-left p-3 rounded-xl transition-colors ${
                  selectedActor?.actor_id === actor.actor_id
                    ? 'bg-rose-500/10 border border-rose-500/40'
                    : 'bg-slate-50 dark:bg-input-200 hover:bg-slate-100 dark:hover:bg-surface-300 border border-transparent'
                }`}
              >
                <div className="font-medium text-sm">{actor.actor_name}</div>
                <div className="text-xs text-muted mt-1">{actor.aliases.slice(0, 3).join(', ')}</div>
              </button>
            ))}
          </div>
        </div>

        {/* Actor Detail */}
        <div className="lg:col-span-2">
          {loading ? (
            <div className="flex items-center justify-center py-12">
              <Loader2 className="w-8 h-8 animate-spin text-rose-600 dark:text-rose-400" />
            </div>
          ) : selectedActor ? (
            <div className="space-y-4">
              {/* Header */}
              <div className="bg-surface-100/40 rounded-xl border border-line-1 p-6">
                <div className="flex items-center justify-between mb-4">
                  <div>
                    <h2 className="text-xl font-bold">{selectedActor.actor_name}</h2>
                    <div className="text-sm text-muted mt-1">{selectedActor.aliases.join(' · ')}</div>
                  </div>
                  <div className="text-right">
                    <div className="text-2xl font-bold text-rose-600 dark:text-rose-400">
                      {selectedActor.confidence}%
                    </div>
                    <div className="text-xs text-muted">Confidence</div>
                    <div className="mt-2 flex justify-end">
                      <PostAnalysisButton
                        title={selectedActor.actor_name}
                        description={`Aliases: ${selectedActor.aliases.join(', ')} · Sectors: ${selectedActor.victimology.preferred_sectors.join(', ')}`}
                        source="Actor DNA"
                      />
                    </div>
                  </div>
                </div>
                <div className="flex flex-wrap gap-2 text-xs text-muted">
                  <span>First seen: {selectedActor.first_seen}</span>
                  <span>•</span>
                  <span>Last seen: {selectedActor.last_seen}</span>
                </div>
              </div>

              {/* TTP Signature */}
              <div className="bg-surface-100/40 rounded-xl border border-line-1">
                <button
                  type="button"
                  onClick={() => toggleSection('ttp')}
                  className="w-full flex items-center justify-between p-4"
                >
                  <span className="font-semibold">TTP Signature</span>
                  {expandedSections.has('ttp') ? (
                    <ChevronDown className="w-4 h-4" />
                  ) : (
                    <ChevronRight className="w-4 h-4" />
                  )}
                </button>
                {expandedSections.has('ttp') && (
                  <div className="px-4 pb-4 grid grid-cols-1 md:grid-cols-2 gap-3">
                    <DNACard
                      title="Initial Access"
                      items={selectedActor.ttp_signature.preferred_initial_access}
                      color="red"
                    />
                    <DNACard title="Execution" items={selectedActor.ttp_signature.preferred_execution} color="orange" />
                    <DNACard
                      title="Persistence"
                      items={selectedActor.ttp_signature.persistence_patterns}
                      color="yellow"
                    />
                    <DNACard title="Evasion" items={selectedActor.ttp_signature.evasion_techniques} color="green" />
                    <DNACard title="C2 Channels" items={selectedActor.ttp_signature.c2_channels} color="blue" />
                    <DNACard title="Tooling" items={selectedActor.ttp_signature.tooling_preferences} color="purple" />
                  </div>
                )}
              </div>

              {/* Victimology */}
              <div className="bg-surface-100/40 rounded-xl border border-line-1">
                <button
                  type="button"
                  onClick={() => toggleSection('victimology')}
                  className="w-full flex items-center justify-between p-4"
                >
                  <span className="font-semibold">Victimology</span>
                  {expandedSections.has('victimology') ? (
                    <ChevronDown className="w-4 h-4" />
                  ) : (
                    <ChevronRight className="w-4 h-4" />
                  )}
                </button>
                {expandedSections.has('victimology') && (
                  <div className="px-4 pb-4 space-y-3">
                    <div>
                      <div className="text-xs text-muted mb-2">Target Sectors</div>
                      <div className="flex flex-wrap gap-2">
                        {selectedActor.victimology.preferred_sectors.map((s) => (
                          <span
                            key={s}
                            className="text-sm px-3 py-1 bg-rose-500/10 text-rose-700 dark:text-rose-300 rounded-full"
                          >
                            {s}
                          </span>
                        ))}
                      </div>
                    </div>
                    <div>
                      <div className="text-xs text-muted mb-2">Target Regions</div>
                      <div className="flex flex-wrap gap-2">
                        {selectedActor.victimology.preferred_regions.map((r) => (
                          <span
                            key={r}
                            className="text-sm px-3 py-1 bg-sky-500/10 text-sky-700 dark:text-sky-300 rounded-full"
                          >
                            {r}
                          </span>
                        ))}
                      </div>
                    </div>
                    <div className="grid grid-cols-2 gap-4 mt-3">
                      <div>
                        <div className="text-xs text-muted">Organization Size</div>
                        <div className="text-sm capitalize">{selectedActor.victimology.organization_size}</div>
                      </div>
                      <div>
                        <div className="text-xs text-muted">Ransom Range</div>
                        <div className="text-sm">{selectedActor.victimology.ransom_range}</div>
                      </div>
                    </div>
                  </div>
                )}
              </div>

              {/* Operational Tempo */}
              <div className="bg-surface-100/40 rounded-xl border border-line-1">
                <button
                  type="button"
                  onClick={() => toggleSection('tempo')}
                  className="w-full flex items-center justify-between p-4"
                >
                  <span className="font-semibold">Operational Tempo</span>
                  {expandedSections.has('tempo') ? (
                    <ChevronDown className="w-4 h-4" />
                  ) : (
                    <ChevronRight className="w-4 h-4" />
                  )}
                </button>
                {expandedSections.has('tempo') && (
                  <div className="px-4 pb-4 grid grid-cols-2 md:grid-cols-3 gap-4">
                    <div>
                      <div className="text-xs text-muted">Active Hours (UTC)</div>
                      <div className="text-sm">
                        {selectedActor.operational_tempo.active_hours_utc[0]}:00 -{' '}
                        {selectedActor.operational_tempo.active_hours_utc[1]}:00
                      </div>
                    </div>
                    <div>
                      <div className="text-xs text-muted">Campaign Duration</div>
                      <div className="text-sm">
                        {selectedActor.operational_tempo.campaign_duration_avg_days} days avg
                      </div>
                    </div>
                    <div>
                      <div className="text-xs text-muted">Dwell Time</div>
                      <div className="text-sm">{selectedActor.operational_tempo.dwell_time_avg_days} days avg</div>
                    </div>
                    <div>
                      <div className="text-xs text-muted">Response Time</div>
                      <div className="text-sm">{selectedActor.operational_tempo.response_time_hours} hours</div>
                    </div>
                    <div>
                      <div className="text-xs text-muted">Seasonal Pattern</div>
                      <div className="text-sm capitalize">
                        {selectedActor.operational_tempo.seasonal_pattern.replace(/_/g, ' ')}
                      </div>
                    </div>
                  </div>
                )}
              </div>

              {/* Infrastructure DNA */}
              <div className="bg-surface-100/40 rounded-xl border border-line-1">
                <button
                  type="button"
                  onClick={() => toggleSection('infra')}
                  className="w-full flex items-center justify-between p-4"
                >
                  <span className="font-semibold">Infrastructure DNA</span>
                  {expandedSections.has('infra') ? (
                    <ChevronDown className="w-4 h-4" />
                  ) : (
                    <ChevronRight className="w-4 h-4" />
                  )}
                </button>
                {expandedSections.has('infra') && (
                  <div className="px-4 pb-4 grid grid-cols-1 md:grid-cols-2 gap-3">
                    <DNACard
                      title="Hosting"
                      items={selectedActor.infrastructure_dna.hosting_preferences}
                      color="cyan"
                    />
                    <DNACard
                      title="Domain Patterns"
                      items={selectedActor.infrastructure_dna.domain_patterns}
                      color="pink"
                    />
                    <DNACard
                      title="SSL Patterns"
                      items={selectedActor.infrastructure_dna.ssl_patterns}
                      color="indigo"
                    />
                    <DNACard title="DNS Patterns" items={selectedActor.infrastructure_dna.dns_patterns} color="teal" />
                  </div>
                )}
              </div>
            </div>
          ) : (
            <div className="flex items-center justify-center py-12 text-muted">
              Select an actor to view their behavioral DNA
            </div>
          )}
        </div>
      </div>
    </DataPageLayout>
  );
}

function DNACard({ title, items, color }: { title: string; items: string[]; color: string }) {
  // DNA category cards are differentiated by their TITLE, not colour. The prior
  // 10-colour rainbow was arbitrary, off-palette, and a generic-AI tell -
  // collapsed to one neutral on-brand surface. `color` is kept for call-site
  // compatibility but no longer themes.
  const surface = 'border-line-1 bg-slate-50/70 dark:bg-surface-200/40';
  const colorMap: Record<string, string> = {
    red: surface,
    orange: surface,
    yellow: surface,
    green: surface,
    blue: surface,
    purple: surface,
    cyan: surface,
    pink: surface,
    indigo: surface,
    teal: surface,
  };

  return (
    <div className={`rounded-xl border p-3 ${colorMap[color] ?? surface}`}>
      <div className="text-xs font-medium text-muted mb-2">{title}</div>
      <div className="flex flex-wrap gap-1">
        {items.map((item) => (
          <span key={item} className="text-xs px-2 py-0.5 bg-surface-300 text-body rounded">
            {item.replace(/_/g, ' ')}
          </span>
        ))}
      </div>
    </div>
  );
}
