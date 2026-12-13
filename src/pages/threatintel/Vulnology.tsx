/** Vulnology — metadata-only mirror of chainreactors/vulnology, a Lean 4
 *  system that turns vulnerability analysis into machine-checked proof, plus
 *  the login-gated ChainReactors Cyber platform where it runs live.
 *  PolyForm Noncommercial: no Lean source, prose or images are vendored. */
import { useState, type JSX } from 'react';
import { BadgeCheck, ExternalLink, FileCode2, GitBranch, Layers3, ShieldCheck } from 'lucide-react';
import { DataPageLayout } from '../../components/DataPageLayout';
import { AiSummaryCard } from '../../components/intel/AiSummaryCard';
import { PostAnalysisButton } from '../../components/threatintel/PostAnalysisButton';
import { PageMeta } from '../../components/PageMeta';
import { Input } from '../../components/ui/Input';
import { TabBar } from '../../components/ui/TabBar';
import { useDataFetch } from '../../hooks/useDataFetch';
import { sanitizeUrl } from '../../lib/sanitize-url';

interface Weakness {
  id: string;
  name: string;
  abstraction: string | null;
  status: string | null;
  structure: string | null;
  formalized: boolean;
  definition?: string;
  clauseCount: number;
  theoremCount: number;
  boundaryCount: number;
  clauses?: Array<{ source: string | null; models: string[]; theorems: string[] }>;
  url: string;
  sourceUrl: string;
}

interface Proof {
  child: string;
  parent: string;
  views: number[];
  transfers: number;
  boundaries: number;
  url: string;
}

interface Index {
  generatedAt: string;
  upstream: {
    repo: string;
    licence: string;
    platform: string;
    platformAccess: string;
    catalogVersion: string | null;
    catalogDate: string | null;
    catalogSource: string | null;
    catalogSha256: string | null;
  };
  counts: Record<string, number>;
  views: Array<{ id: number; name: string; type: string | null; status: string | null; members: number; url: string }>;
  weaknessIndex: Weakness[];
  documented: { kernel: string; claims: string; adapters: string; soundness: string };
  notes: string[];
}

interface WeaknessList {
  count: number;
  weaknesses: Weakness[];
}

interface ProofList {
  count: number;
  returned: number;
  proofs: Proof[];
}

type Tab = 'overview' | 'weaknesses' | 'views' | 'proofs' | 'about';
const TABS: Array<{ id: Tab; label: string; icon: typeof Layers3 }> = [
  { id: 'overview', label: 'Overview', icon: Layers3 },
  { id: 'weaknesses', label: 'Weaknesses', icon: ShieldCheck },
  { id: 'views', label: 'CWE Views', icon: FileCode2 },
  { id: 'proofs', label: 'Parent proofs', icon: GitBranch },
  { id: 'about', label: 'Scope & licence', icon: BadgeCheck },
];

const LINK = 'inline-flex items-center gap-1 text-accent-text hover:underline';

function Stat({ label, value }: { label: string; value: number }) {
  return (
    <div className="rounded-card border border-line-1 bg-surface-100 p-3">
      <div className="font-mono text-base font-semibold text-heading">{value.toLocaleString()}</div>
      <div className="mt-0.5 text-mini text-muted">{label}</div>
    </div>
  );
}

function Overview({ data }: { data: Index }) {
  const stats = data.counts;
  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
        <Stat label="Formalized weaknesses" value={stats.formalized ?? 0} />
        <Stat label="Parent proofs" value={stats.parentProofs ?? 0} />
        <Stat label="CWE catalogue entries" value={stats.catalogEntries ?? 0} />
        <Stat label="Lean modules (CWE)" value={stats.cweModules ?? 0} />
      </div>
      <div className="rounded-card border border-line-1 bg-surface-100 p-4">
        <h3 className="text-sm font-semibold text-heading">Conditional soundness, not absolute truth</h3>
        <p className="mt-1.5 text-mini leading-relaxed text-muted">{data.documented.soundness}</p>
        <p className="mt-2 text-mini leading-relaxed text-muted">{data.documented.claims}</p>
        <p className="mt-2 text-mini leading-relaxed text-muted">{data.documented.adapters}</p>
        <div className="mt-3 flex flex-wrap gap-2 text-mini font-mono">
          <span className="rounded-control border border-line-1 px-2 py-1 text-muted">{data.documented.kernel}</span>
          <span className="rounded-control border border-line-1 px-2 py-1 text-muted">
            CWE {data.upstream.catalogVersion} · {data.upstream.catalogDate}
          </span>
        </div>
      </div>
      <div className="rounded-card border border-brand-500/30 bg-brand-500/5 p-4">
        <h3 className="text-sm font-semibold text-heading">Live on ChainReactors Cyber</h3>
        <p className="mt-1.5 text-mini leading-relaxed text-muted">
          The verifier runs on the ChainReactors Cyber platform. {data.upstream.platformAccess}
        </p>
        <a
          href={sanitizeUrl(data.upstream.platform)}
          target="_blank"
          rel="noreferrer"
          className={`${LINK} mt-3 text-mini font-medium`}
        >
          Open the platform <ExternalLink size={12} />
        </a>
      </div>
    </div>
  );
}

function WeaknessesTab({ active }: { active: boolean }) {
  const [q, setQ] = useState('');
  const [formalized, setFormalized] = useState(true);
  const [selected, setSelected] = useState<string | null>(null);
  const query = q.trim() ? `&q=${encodeURIComponent(q.trim())}` : '';
  const { data, loading, error } = useDataFetch<WeaknessList>({
    url: active ? `/api/v1/vulnology/weaknesses?formalized=${formalized}${query}&limit=200` : null,
    ttl: 10 * 60_000,
  });
  const detail = useDataFetch<Weakness>({
    url: selected ? `/api/v1/vulnology/weaknesses/${encodeURIComponent(selected)}` : null,
    ttl: 10 * 60_000,
  });

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <div className="w-full max-w-sm">
          <Input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="CWE id or weakness name…"
            aria-label="Search weaknesses"
            className="py-1.5"
          />
        </div>
        <button
          type="button"
          aria-pressed={formalized}
          onClick={() => setFormalized((v) => !v)}
          className={`rounded-control border px-2.5 py-1 text-mini font-mono ${
            formalized
              ? 'border-brand-500/60 bg-brand-500/10 text-brand-600 dark:text-brand-400'
              : 'border-line-1 text-muted hover:border-brand-500/30'
          }`}
        >
          formalized only
        </button>
        {data && (
          <span className="text-mini text-muted" aria-live="polite">
            {data.count} rows
          </span>
        )}
      </div>
      {loading && !data && <p className="text-mini font-mono text-muted">loading weaknesses…</p>}
      {error && !data && (
        <p className="text-mini text-rose-600 dark:text-rose-400" role="alert">
          {error}
        </p>
      )}
      {data && data.weaknesses.length > 0 && (
        <AiSummaryCard
          surface="Vulnology Weaknesses"
          requireAdmin={false}
          autoFetch={false}
          items={data.weaknesses.slice(0, 20).map((w) => ({
            title: `${w.id} ${w.name}`,
            body: w.definition ?? [w.abstraction, w.status].filter(Boolean).join(' · '),
            source: 'Vulnology',
          }))}
        />
      )}
      {data && (
        <div className="overflow-x-auto rounded-card border border-line-1">
          <table className="w-full text-mini">
            <caption className="sr-only">
              Formalized CWE weaknesses with clause, theorem and counterexample-boundary counts
            </caption>
            <thead className="bg-surface-200 text-muted">
              <tr>
                <th scope="col" className="px-3 py-2 text-left font-medium">
                  CWE
                </th>
                <th scope="col" className="px-3 py-2 text-left font-medium">
                  Name
                </th>
                <th scope="col" className="px-3 py-2 text-left font-medium">
                  Abstraction
                </th>
                <th scope="col" className="px-3 py-2 text-right font-medium">
                  Clauses
                </th>
                <th scope="col" className="px-3 py-2 text-right font-medium">
                  Theorems
                </th>
                <th scope="col" className="px-3 py-2 text-right font-medium">
                  Boundaries
                </th>
                <th scope="col" className="px-3 py-2 text-right font-medium">
                  AI
                </th>
              </tr>
            </thead>
            <tbody>
              {data.weaknesses.map((w) => (
                <tr key={w.id} className="border-t border-line-1 hover:bg-wash">
                  <td className="px-3 py-2 font-mono">
                    <button
                      type="button"
                      onClick={() => setSelected(w.id)}
                      aria-expanded={selected === w.id}
                      className="text-accent-text hover:underline"
                    >
                      {w.id}
                    </button>
                  </td>
                  <td className="px-3 py-2 text-fg">{w.name}</td>
                  <td className="px-3 py-2 text-muted">{w.abstraction ?? '—'}</td>
                  <td className="px-3 py-2 text-right font-mono text-muted">{w.clauseCount}</td>
                  <td className="px-3 py-2 text-right font-mono text-muted">{w.theoremCount}</td>
                  <td className="px-3 py-2 text-right font-mono text-muted">{w.boundaryCount}</td>
                  <td className="px-3 py-2 text-right">
                    <PostAnalysisButton
                      compact
                      title={`${w.id} ${w.name}`}
                      description={w.definition ?? ''}
                      source="Vulnology"
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div aria-live="polite">
        {selected && detail.loading && !detail.data && (
          <p className="text-mini font-mono text-muted">loading {selected}…</p>
        )}
        {selected && detail.error && !detail.data && (
          <p className="text-mini text-rose-600 dark:text-rose-400" role="alert">
            Could not load {selected}: {detail.error}
          </p>
        )}
        {detail.data && (
          <div className="rounded-card border border-line-1 bg-surface-100 p-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="font-mono text-sm font-semibold text-heading">{detail.data.id}</h3>
                <p className="text-mini text-muted">{detail.data.name}</p>
              </div>
              <div className="flex gap-3 text-mini font-mono">
                <a href={sanitizeUrl(detail.data.url)} target="_blank" rel="noreferrer" className={LINK}>
                  Cyber <ExternalLink size={11} />
                </a>
                <a href={sanitizeUrl(detail.data.sourceUrl)} target="_blank" rel="noreferrer" className={LINK}>
                  Upstream <ExternalLink size={11} />
                </a>
                <PostAnalysisButton
                  compact
                  title={`${detail.data.id} ${detail.data.name}`}
                  description={detail.data.definition ?? ''}
                  source="Vulnology"
                />
              </div>
            </div>
            {detail.data.definition && <p className="mt-2 font-mono text-mini text-muted">{detail.data.definition}</p>}
            {detail.data.clauses && detail.data.clauses.length > 0 && (
              <ul className="mt-3 space-y-2">
                {detail.data.clauses.map((clause, i) => (
                  <li
                    key={`${clause.source ?? 'clause'}-${i}`}
                    className="rounded-control border border-line-1 p-2 text-mini"
                  >
                    <span className="font-mono text-muted">{clause.source ?? 'clause'}</span>
                    <div className="mt-1 text-fg">models: {clause.models.join(', ') || '—'}</div>
                    <div className="mt-0.5 text-muted">theorems: {clause.theorems.join(', ') || '—'}</div>
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

function ViewsTab({ data }: { data: Index }) {
  return (
    <div className="grid gap-2 sm:grid-cols-2">
      {data.views.map((v) => (
        <a
          key={v.id}
          href={sanitizeUrl(v.url)}
          target="_blank"
          rel="noreferrer"
          className="rounded-card border border-line-1 bg-surface-100 p-3 hover:border-brand-500/50"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-mini text-accent-text">View {v.id}</span>
            <span className="text-mini text-muted">{v.members} listed members</span>
          </div>
          <div className="mt-1 text-mini font-medium text-heading">{v.name}</div>
          <div className="mt-1 text-mini text-muted">
            {v.type ?? '—'} · {v.status ?? '—'}
          </div>
        </a>
      ))}
    </div>
  );
}

function ProofsTab({ active }: { active: boolean }) {
  const [q, setQ] = useState('');
  const query = q.trim() ? `&child=${encodeURIComponent(q.trim())}` : '';
  const { data, loading, error } = useDataFetch<ProofList>({
    url: active ? `/api/v1/vulnology/proofs?limit=200${query}` : null,
    ttl: 10 * 60_000,
  });
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <div className="w-full max-w-sm">
          <Input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Filter by child CWE…"
            aria-label="Filter parent proofs by child CWE"
            className="py-1.5"
          />
        </div>
        {data && (
          <span className="text-mini text-muted" aria-live="polite">
            {data.returned} of {data.count} proofs
          </span>
        )}
      </div>
      {loading && !data && <p className="text-mini font-mono text-muted">loading proofs…</p>}
      {error && !data && (
        <p className="text-mini text-rose-600 dark:text-rose-400" role="alert">
          {error}
        </p>
      )}
      {data && (
        <div className="grid gap-2 sm:grid-cols-2">
          {data.proofs.map((p, i) => (
            <div
              key={`${p.child}-${p.parent}-${i}`}
              className="rounded-card border border-line-1 bg-surface-100 p-3 text-mini"
            >
              <div className="font-mono font-medium text-heading">
                {p.child} → {p.parent}
              </div>
              <div className="mt-1 text-muted">
                views: {p.views.join(', ') || '—'} · transfers: {p.transfers} · counterexamples: {p.boundaries}
              </div>
              <a href={sanitizeUrl(p.url)} target="_blank" rel="noreferrer" className={`${LINK} mt-2`}>
                Upstream proof <ExternalLink size={11} />
              </a>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function AboutTab({ data }: { data: Index }) {
  return (
    <div className="space-y-3 rounded-card border border-line-1 bg-surface-100 p-4 text-mini leading-relaxed text-muted">
      <p>
        <span className="font-semibold text-heading">Licence:</span> {data.upstream.licence}
      </p>
      <p>This is a metadata-only mirror. {data.notes.join(' ')}</p>
      <p>
        A formal proof is conditional on the bound evidence and explicit premises. It does not assert real-world
        exploitation; compromise evidence comes from the CVE enrichment surfaces.
      </p>
      <p className="font-mono">CWE catalogue SHA-256: {data.upstream.catalogSha256 ?? 'unknown'}</p>
      <a href={sanitizeUrl(data.upstream.repo)} target="_blank" rel="noreferrer" className={`${LINK} font-medium`}>
        Upstream repository <ExternalLink size={12} />
      </a>
    </div>
  );
}

export default function Vulnology(): JSX.Element {
  const [tab, setTab] = useState<Tab>('overview');
  const { data, loading, error } = useDataFetch<Index>({ url: '/api/v1/vulnology/', ttl: 10 * 60_000 });
  return (
    <DataPageLayout
      backTo="/threatintel"
      icon={<ShieldCheck size={28} />}
      title="Vulnology"
      description="A metadata mirror of the Lean 4 formal system that machine-checks vulnerability claims against CWE definitions, plus the ChainReactors Cyber platform where the verifier runs."
      maxWidthClass="max-w-7xl"
    >
      <PageMeta
        title="Vulnology — machine-checked CWE formalisation"
        description="860 formalized CWE weaknesses, 1,042 parent-classification proofs and counterexample boundaries, mirrored as attribution-only metadata."
        section="Threat Intel"
        canonicalPath="/threatintel/vulnology"
      />
      <TabBar
        tabs={TABS.map(({ id, label }) => ({ id, label }))}
        active={tab}
        onChange={(id) => setTab(id as Tab)}
        label="Vulnology sections"
        className="mb-5"
      />
      {loading && !data && <p className="text-mini font-mono text-muted">loading the formalisation catalogue…</p>}
      {error && !data && (
        <p className="text-mini text-rose-600 dark:text-rose-400" role="alert">
          {error}
        </p>
      )}
      {data && tab === 'overview' && <Overview data={data} />}
      {tab === 'weaknesses' && <WeaknessesTab active={tab === 'weaknesses'} />}
      {data && tab === 'views' && <ViewsTab data={data} />}
      {tab === 'proofs' && <ProofsTab active={tab === 'proofs'} />}
      {data && tab === 'about' && <AboutTab data={data} />}
      {!data && !loading && !error && <p className="text-mini text-muted">No Vulnology manifest is deployed yet.</p>}
    </DataPageLayout>
  );
}
