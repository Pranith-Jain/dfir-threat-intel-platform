/** Vulnology — metadata-only mirror of chainreactors/vulnology, a Lean 4
 *  system that turns vulnerability analysis into machine-checked proof, plus
 *  the login-gated ChainReactors Cyber platform where it runs live.
 *  PolyForm Noncommercial: no Lean source, prose or images are vendored. */
import { useState, type JSX } from 'react';
import { BadgeCheck, ExternalLink, FileCode2, GitBranch, Layers3, Search, ShieldCheck } from 'lucide-react';
import { DataPageLayout } from '../../components/DataPageLayout';
import { PageMeta } from '../../components/PageMeta';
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
  module: string | null;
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

function Stat({ label, value }: { label: string; value: number }) {
  return (
    <div className="rounded-lg border border-line-1 bg-surface-100 p-3">
      <div className="font-mono text-base font-semibold text-heading">{value.toLocaleString()}</div>
      <div className="mt-0.5 text-mini text-muted">{label}</div>
    </div>
  );
}

function SearchBox({
  value,
  onChange,
  placeholder,
}: {
  value: string;
  onChange: (v: string) => void;
  placeholder: string;
}) {
  return (
    <div className="relative w-full max-w-sm">
      <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" />
      <input
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        className="w-full rounded-lg border border-line-1 bg-surface-100 py-1.5 pl-8 pr-3 text-mini text-fg placeholder:text-muted focus:border-sky-500 focus:outline-none"
      />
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
      <div className="rounded-xl border border-line-1 bg-surface-100 p-4">
        <h3 className="text-sm font-semibold text-heading">Conditional soundness, not absolute truth</h3>
        <p className="mt-1.5 text-mini leading-relaxed text-muted">{data.documented.soundness}</p>
        <p className="mt-2 text-mini leading-relaxed text-muted">{data.documented.claims}</p>
        <p className="mt-2 text-mini leading-relaxed text-muted">{data.documented.adapters}</p>
        <div className="mt-3 flex flex-wrap gap-2 text-mini font-mono">
          <span className="rounded border border-line-1 px-2 py-1 text-muted">{data.documented.kernel}</span>
          <span className="rounded border border-line-1 px-2 py-1 text-muted">
            CWE {data.upstream.catalogVersion} · {data.upstream.catalogDate}
          </span>
        </div>
      </div>
      <div className="rounded-xl border border-sky-500/30 bg-sky-500/5 p-4">
        <h3 className="text-sm font-semibold text-heading">Live on ChainReactors Cyber</h3>
        <p className="mt-1.5 text-mini leading-relaxed text-muted">
          The verifier runs on the ChainReactors Cyber platform. {data.upstream.platformAccess}
        </p>
        <a
          href={sanitizeUrl(data.upstream.platform)}
          target="_blank"
          rel="noreferrer"
          className="mt-3 inline-flex items-center gap-1 text-mini font-medium text-sky-600 hover:underline dark:text-sky-400"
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
        <SearchBox value={q} onChange={setQ} placeholder="CWE id or weakness name…" />
        <button
          type="button"
          aria-pressed={formalized}
          onClick={() => setFormalized((v) => !v)}
          className={`rounded-full border px-2.5 py-1 text-mini font-mono ${formalized ? 'border-emerald-500/50 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300' : 'border-line-1 text-muted'}`}
        >
          formalized only
        </button>
        {data && <span className="text-mini text-muted">{data.count} rows</span>}
      </div>
      {loading && !data && <p className="text-mini font-mono text-muted">loading weaknesses…</p>}
      {error && !data && <p className="text-mini text-rose-600 dark:text-rose-400">{error}</p>}
      {data && (
        <div className="overflow-x-auto rounded-lg border border-line-1">
          <table className="w-full text-mini">
            <thead className="bg-surface-200 text-muted">
              <tr>
                <th className="px-3 py-2 text-left font-medium">CWE</th>
                <th className="px-3 py-2 text-left font-medium">Name</th>
                <th className="px-3 py-2 text-left font-medium">Abstraction</th>
                <th className="px-3 py-2 text-right font-medium">Clauses</th>
                <th className="px-3 py-2 text-right font-medium">Theorems</th>
                <th className="px-3 py-2 text-right font-medium">Boundaries</th>
              </tr>
            </thead>
            <tbody>
              {data.weaknesses.map((w) => (
                <tr key={w.id} className="border-t border-line-1 hover:bg-surface-100">
                  <td className="px-3 py-2 font-mono">
                    <button
                      type="button"
                      onClick={() => setSelected(w.id)}
                      className="text-sky-600 hover:underline dark:text-sky-400"
                    >
                      {w.id}
                    </button>
                  </td>
                  <td className="px-3 py-2 text-fg">{w.name}</td>
                  <td className="px-3 py-2 text-muted">{w.abstraction ?? '—'}</td>
                  <td className="px-3 py-2 text-right font-mono text-muted">{w.clauseCount}</td>
                  <td className="px-3 py-2 text-right font-mono text-muted">{w.theoremCount}</td>
                  <td className="px-3 py-2 text-right font-mono text-muted">{w.boundaryCount}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {detail.data && (
        <div className="rounded-xl border border-line-1 bg-surface-100 p-4">
          <div className="flex items-center justify-between gap-3">
            <div>
              <h3 className="font-mono text-sm font-semibold text-heading">{detail.data.id}</h3>
              <p className="text-mini text-muted">{detail.data.name}</p>
            </div>
            <div className="flex gap-3 text-mini font-mono">
              <a
                href={sanitizeUrl(detail.data.url)}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1 text-sky-600 hover:underline dark:text-sky-400"
              >
                Cyber <ExternalLink size={11} />
              </a>
              <a
                href={sanitizeUrl(detail.data.sourceUrl)}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1 text-sky-600 hover:underline dark:text-sky-400"
              >
                Lean module <ExternalLink size={11} />
              </a>
            </div>
          </div>
          {detail.data.clauses && detail.data.clauses.length > 0 && (
            <ul className="mt-3 space-y-2">
              {detail.data.clauses.map((clause, i) => (
                <li key={i} className="rounded border border-line-1 p-2 text-mini">
                  <span className="font-mono text-muted">{clause.source}</span>
                  <div className="mt-1 text-fg">models: {clause.models.join(', ') || '—'}</div>
                  <div className="mt-0.5 text-muted">theorems: {clause.theorems.join(', ') || '—'}</div>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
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
          className="rounded-lg border border-line-1 bg-surface-100 p-3 hover:border-sky-500/50"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-mini text-sky-600 dark:text-sky-400">View {v.id}</span>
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
        <SearchBox value={q} onChange={setQ} placeholder="Filter by child CWE…" />
        {data && (
          <span className="text-mini text-muted">
            {data.returned} of {data.count} proofs
          </span>
        )}
      </div>
      {loading && !data && <p className="text-mini font-mono text-muted">loading proofs…</p>}
      {error && !data && <p className="text-mini text-rose-600 dark:text-rose-400">{error}</p>}
      {data && (
        <div className="grid gap-2 sm:grid-cols-2">
          {data.proofs.map((p, i) => (
            <div
              key={`${p.child}-${p.parent}-${i}`}
              className="rounded-lg border border-line-1 bg-surface-100 p-3 text-mini"
            >
              <div className="font-mono font-medium text-heading">
                {p.child} → {p.parent}
              </div>
              <div className="mt-1 text-muted">
                views: {p.views.join(', ') || '—'} · transfers: {p.transfers} · counterexamples: {p.boundaries}
              </div>
              <a
                href={sanitizeUrl(p.url)}
                target="_blank"
                rel="noreferrer"
                className="mt-2 inline-flex items-center gap-1 text-sky-600 hover:underline dark:text-sky-400"
              >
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
    <div className="space-y-3 rounded-xl border border-line-1 bg-surface-100 p-4 text-mini leading-relaxed text-muted">
      <p>
        <span className="font-semibold text-heading">Licence:</span> {data.upstream.licence}
      </p>
      <p>This is a metadata-only mirror. {data.notes.join(' ')}</p>
      <p>
        A formal proof is conditional on the bound evidence and explicit premises. It does not assert real-world
        exploitation; compromise evidence comes from the CVE enrichment surfaces.
      </p>
      <p className="font-mono">CWE catalogue SHA-256: {data.upstream.catalogSha256 ?? 'unknown'}</p>
      <a
        href={sanitizeUrl(data.upstream.repo)}
        target="_blank"
        rel="noreferrer"
        className="inline-flex items-center gap-1 font-medium text-sky-600 hover:underline dark:text-sky-400"
      >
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
      description="A metadata mirror of the Lean 4 formal system that machine-checks vulnerability claims against CWE definitions — plus the ChainReactors Cyber platform where the verifier runs."
      maxWidthClass="max-w-7xl"
    >
      <PageMeta
        title="Vulnology — machine-checked CWE formalisation"
        description="860 formalized CWE weaknesses, 1,042 parent-classification proofs and counterexample boundaries, mirrored as attribution-only metadata."
        section="Threat Intel"
        canonicalPath="/threatintel/vulnology"
      />
      <div className="mb-5 flex flex-wrap gap-1.5" role="tablist" aria-label="Vulnology sections">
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
      {loading && !data && <p className="text-mini font-mono text-muted">loading the formalisation catalogue…</p>}
      {error && !data && <p className="text-mini text-rose-600 dark:text-rose-400">{error}</p>}
      {data && tab === 'overview' && <Overview data={data} />}
      {tab === 'weaknesses' && <WeaknessesTab active={tab === 'weaknesses'} />}
      {data && tab === 'views' && <ViewsTab data={data} />}
      {tab === 'proofs' && <ProofsTab active={tab === 'proofs'} />}
      {data && tab === 'about' && <AboutTab data={data} />}
    </DataPageLayout>
  );
}
