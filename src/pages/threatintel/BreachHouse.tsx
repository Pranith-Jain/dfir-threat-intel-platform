/** BreachHouse — metadata-only mirror of breach.house public HTML listings.
 *  No API calls, no gated content, no upstream prose: factual rows + links. */
import { useState, type JSX } from 'react';
import { Building2, ExternalLink, Globe2, Home, Info, Layers3, Mail, Search, Skull, Users } from 'lucide-react';
import { DataPageLayout } from '../../components/DataPageLayout';
import { PageMeta } from '../../components/PageMeta';
import { useDataFetch } from '../../hooks/useDataFetch';
import { sanitizeUrl } from '../../lib/sanitize-url';
import { AiSummaryCard } from '../../components/intel/AiSummaryCard';
import { PostAnalysisButton } from '../../components/threatintel/PostAnalysisButton';

interface Upstream {
  site: string;
  robots: string;
  licence: string;
  apiAccess: string;
  disclaimer: string;
  pages: Record<string, string>;
}
interface Row {
  id: string;
  target: string;
  group: string | null;
  country: string | null;
  sector: string | null;
  sectorSlug: string | null;
  leakStatus: string | null;
  discovered: string | null;
  url: string;
}
interface Group {
  slug: string;
  name: string;
  targets: number;
  recent: string | null;
  url: string;
}
interface Sector {
  slug: string;
  name: string;
  victims: number;
  url: string;
}
interface Country {
  code: string;
  name: string;
  ransomware: number;
  breaches: number;
  leads: number;
  total: number;
  url: string;
}
interface Index {
  generatedAt: string;
  upstream: Upstream;
  counts: Record<string, number>;
  notes: string[];
  groups: Group[];
  sectors: Sector[];
  countries: Country[];
  samples: { victims: Row[]; breaches: Row[]; leads: Row[]; stealers: Row[] };
}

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
const ext = (url: string, label: string) => (
  <a
    href={sanitizeUrl(url)}
    target="_blank"
    rel="noreferrer"
    className="inline-flex items-center gap-1 text-mini font-medium text-sky-600 hover:underline dark:text-sky-400"
  >
    {label} <ExternalLink size={11} />
  </a>
);
function leakClass(s: string | null) {
  if (s === 'leaked') return 'bg-rose-500/10 text-rose-600 dark:text-rose-400';
  if (s === 'deleted') return 'bg-surface-200 text-muted';
  return 'bg-amber-500/10 text-amber-700 dark:text-amber-300';
}

type Tab = 'overview' | 'victims' | 'groups' | 'breaches' | 'leads' | 'stealers' | 'countries';
const TABS: Array<{ id: Tab; label: string; icon: typeof Home }> = [
  { id: 'overview', label: 'Overview', icon: Home },
  { id: 'victims', label: 'Victims', icon: Skull },
  { id: 'groups', label: 'Groups', icon: Users },
  { id: 'breaches', label: 'Breaches', icon: Building2 },
  { id: 'leads', label: 'Leads', icon: Mail },
  { id: 'stealers', label: 'Stealers', icon: Layers3 },
  { id: 'countries', label: 'Countries', icon: Globe2 },
];
function Overview({ data }: { data: Index }) {
  const top = [...data.countries].sort((a, b) => b.total - a.total).slice(0, 10);
  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
        <Stat label="Ransomware groups indexed" value={data.counts.groups ?? 0} />
        <Stat label="Countries mirrored" value={data.counts.countries ?? 0} />
        <Stat label="Sectors" value={data.counts.sectors ?? 0} />
        <Stat label="Victims (latest mirror page)" value={data.counts.victims ?? 0} />
      </div>
      <div className="rounded-xl border border-line-1 bg-surface-100 p-4">
        <h3 className="text-sm font-semibold text-heading">Metadata-only mirror</h3>
        <p className="mt-1.5 text-mini leading-relaxed text-muted">
          {data.upstream.licence}. {data.upstream.apiAccess}: listing rows carry target, actor, country, sector,
          discovery date and leak status, each deep-linking the canonical upstream record. No gated Telegram links,
          screenshots, stolen-content text or upstream prose are stored.
        </p>
        <div className="mt-3 flex flex-wrap gap-3 text-mini font-mono">
          {ext(data.upstream.site, 'breach.house')}
          {ext(data.upstream.robots, 'robots.txt')}
          {ext(data.upstream.disclaimer, 'Disclaimer')}
        </div>
      </div>
      {top.length > 0 && (
        <AiSummaryCard
          surface="BreachHouse Overview"
          dayKey={data.generatedAt?.slice(0, 10)}
          requireAdmin={false}
          autoFetch={false}
          items={top.slice(0, 20).map((c) => ({
            title: `${c.code} ${c.name}`,
            body: `${c.total.toLocaleString()} total · ${c.ransomware.toLocaleString()} ransomware · ${c.breaches.toLocaleString()} breaches`,
            source: 'BreachHouse',
          }))}
        />
      )}
      <div className="rounded-xl border border-line-1 bg-surface-100 p-4">
        <h3 className="text-sm font-semibold text-heading">Most-targeted countries (mirrored counts)</h3>
        <div className="mt-2 overflow-x-auto">
          <table className="w-full text-mini">
            <thead className="text-muted">
              <tr>
                {['Country', 'Ransomware', 'Breaches', 'Leads', 'Total', ''].map((h) => (
                  <th key={h} className="px-2 py-1.5 text-left font-medium">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {top.map((c) => (
                <tr key={c.code} className="border-t border-line-1">
                  <td className="px-2 py-1.5 text-fg">
                    <span className="font-mono text-muted">{c.code}</span> {c.name}
                  </td>
                  <td className="px-2 py-1.5 font-mono text-muted">{c.ransomware.toLocaleString()}</td>
                  <td className="px-2 py-1.5 font-mono text-muted">{c.breaches.toLocaleString()}</td>
                  <td className="px-2 py-1.5 font-mono text-muted">{c.leads.toLocaleString()}</td>
                  <td className="px-2 py-1.5 font-mono font-semibold text-heading">{c.total.toLocaleString()}</td>
                  <td className="px-2 py-1.5">
                    <span className="flex items-center gap-2">
                      {ext(c.url, 'Upstream')}
                      <PostAnalysisButton
                        compact
                        title={`${c.code} ${c.name}`}
                        description={`${c.total.toLocaleString()} total · ${c.ransomware.toLocaleString()} ransomware · ${c.breaches.toLocaleString()} breaches`}
                        source="BreachHouse"
                      />
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      {data.sectors.length > 0 && (
        <div className="rounded-xl border border-line-1 bg-surface-100 p-4">
          <h3 className="text-sm font-semibold text-heading">Sectors</h3>
          <div className="mt-2 flex flex-wrap gap-1.5">
            {data.sectors.map((s) => (
              <span key={s.slug} className="rounded-full border border-line-1 px-2.5 py-1 text-mini text-muted">
                {s.name} · <span className="font-mono text-fg">{s.victims.toLocaleString()}</span>
              </span>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

function LedgerTab({ kind }: { kind: 'victims' | 'breaches' | 'leads' | 'stealers' }) {
  const [q, setQ] = useState('');
  const [status, setStatus] = useState('');
  const query = `/api/v1/breachhouse/${kind}?limit=200${q.trim() ? `&q=${encodeURIComponent(q.trim())}` : ''}${status ? `&leakStatus=${encodeURIComponent(status)}` : ''}`;
  const { data, loading, error } = useDataFetch<{ returned: number } & Record<string, Row[]>>({
    url: query,
    ttl: 10 * 60_000,
  });
  const rows = data?.[kind] ?? [];
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <SearchBox value={q} onChange={setQ} placeholder="Target, actor, country or sector…" />
        <select
          value={status}
          onChange={(e) => setStatus(e.target.value)}
          className="rounded-lg border border-line-1 bg-surface-100 px-2 py-1.5 text-mini text-fg"
        >
          <option value="">all leak statuses</option>
          <option value="leaked">leaked</option>
          <option value="pending">pending</option>
          <option value="deleted">deleted</option>
        </select>
        {data && <span className="text-mini text-muted">{data.returned} rows</span>}
      </div>
      {loading && !data && <p className="text-mini font-mono text-muted">loading ledger…</p>}
      {error && !data && <p className="text-mini text-rose-600 dark:text-rose-400">{error}</p>}
      {data && rows.length === 0 && <p className="text-mini text-muted">No rows match.</p>}
      {rows.length > 0 && (
        <AiSummaryCard
          surface={`BreachHouse ${kind}`}
          requireAdmin={false}
          autoFetch={false}
          items={rows.slice(0, 20).map((r) => ({
            title: r.target,
            body: `${r.group ?? ''} · ${r.country ?? ''} · ${r.sector ?? ''} · ${r.leakStatus ?? ''}`,
            source: 'BreachHouse',
          }))}
        />
      )}
      {rows.length > 0 && (
        <div className="overflow-x-auto rounded-lg border border-line-1">
          <table className="w-full text-mini">
            <thead className="bg-surface-200 text-muted">
              <tr>
                {['Target', 'Actor', 'Ctry', 'Sector', 'Discovered', 'Leak status', ''].map((h) => (
                  <th key={h} className="px-3 py-2 text-left font-medium">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id} className="border-t border-line-1 hover:bg-surface-100">
                  <td className="max-w-[300px] truncate px-3 py-2 font-medium text-fg" title={r.target}>
                    {r.target}
                  </td>
                  <td className="px-3 py-2 text-muted">{r.group ?? '—'}</td>
                  <td className="px-3 py-2 font-mono text-muted">{r.country ?? '—'}</td>
                  <td className="px-3 py-2 text-muted">{r.sector ?? '—'}</td>
                  <td className="px-3 py-2 font-mono text-muted">{r.discovered ?? '—'}</td>
                  <td className="px-3 py-2">
                    {r.leakStatus ? (
                      <span className={`rounded px-1.5 py-0.5 font-mono ${leakClass(r.leakStatus)}`}>
                        {r.leakStatus}
                      </span>
                    ) : (
                      '—'
                    )}
                  </td>
                  <td className="px-3 py-2">
                    <span className="flex items-center gap-2">
                      {ext(r.url, 'Upstream')}
                      <PostAnalysisButton
                        compact
                        title={r.target}
                        description={`${r.group ?? ''} · ${r.country ?? ''} · ${r.sector ?? ''} · ${r.leakStatus ?? ''}`}
                        source="BreachHouse"
                      />
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function GroupsTab({ data }: { data: Index }) {
  const [q, setQ] = useState('');
  const rows = data.groups.filter(
    (g) => !q.trim() || `${g.name} ${g.slug}`.toLowerCase().includes(q.trim().toLowerCase())
  );
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <SearchBox value={q} onChange={setQ} placeholder="Filter groups…" />
        <span className="text-mini text-muted">{rows.length} groups</span>
      </div>
      {rows.length > 0 && (
        <AiSummaryCard
          surface="BreachHouse Groups"
          dayKey={data.generatedAt?.slice(0, 10)}
          requireAdmin={false}
          autoFetch={false}
          items={rows.slice(0, 20).map((g) => ({
            title: g.name,
            body: `${g.targets.toLocaleString()} targets${g.recent ? ` · latest ${g.recent}` : ''}`,
            source: 'BreachHouse',
          }))}
        />
      )}
      <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
        {rows.map((g) => (
          <div key={g.slug} className="rounded-lg border border-line-1 bg-surface-100 p-3 text-mini">
            <div className="flex items-center justify-between gap-2">
              <span className="font-medium text-heading">{g.name}</span>
              {ext(g.url, 'Upstream')}
            </div>
            <div className="mt-1 font-mono text-muted">
              {g.targets.toLocaleString()} targets{g.recent ? ` · latest ${g.recent}` : ''}
            </div>
            <div className="mt-2 flex justify-end">
              <PostAnalysisButton
                compact
                title={g.name}
                description={`${g.targets.toLocaleString()} targets${g.recent ? ` · latest ${g.recent}` : ''}`}
                source="BreachHouse"
              />
            </div>
          </div>
        ))}
      </div>
      {rows.length === 0 && <p className="text-mini text-muted">No groups match.</p>}
    </div>
  );
}

function CountriesTab({ data }: { data: Index }) {
  const [q, setQ] = useState('');
  const rows = data.countries.filter(
    (c) => !q.trim() || `${c.code} ${c.name}`.toLowerCase().includes(q.trim().toLowerCase())
  );
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <SearchBox value={q} onChange={setQ} placeholder="Country or ISO code…" />
        <span className="text-mini text-muted">{rows.length} countries</span>
      </div>
      {rows.length > 0 && (
        <AiSummaryCard
          surface="BreachHouse Countries"
          dayKey={data.generatedAt?.slice(0, 10)}
          requireAdmin={false}
          autoFetch={false}
          items={rows.slice(0, 20).map((c) => ({
            title: `${c.code} ${c.name}`,
            body: `${c.total.toLocaleString()} total · ${c.ransomware.toLocaleString()} ransomware · ${c.breaches.toLocaleString()} breaches`,
            source: 'BreachHouse',
          }))}
        />
      )}
      <div className="overflow-x-auto rounded-lg border border-line-1">
        <table className="w-full text-mini">
          <thead className="bg-surface-200 text-muted">
            <tr>
              {['Country', 'Ransomware', 'Breaches', 'Leads', 'Total', ''].map((h) => (
                <th key={h} className="px-3 py-2 text-left font-medium">
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((c) => (
              <tr key={c.code} className="border-t border-line-1 hover:bg-surface-100">
                <td className="px-3 py-2 text-fg">
                  <span className="font-mono text-muted">{c.code}</span> {c.name}
                </td>
                <td className="px-3 py-2 font-mono text-muted">{c.ransomware.toLocaleString()}</td>
                <td className="px-3 py-2 font-mono text-muted">{c.breaches.toLocaleString()}</td>
                <td className="px-3 py-2 font-mono text-muted">{c.leads.toLocaleString()}</td>
                <td className="px-3 py-2 font-mono font-semibold text-heading">{c.total.toLocaleString()}</td>
                <td className="px-3 py-2">
                  <span className="flex items-center gap-2">
                    {ext(c.url, 'Upstream')}
                    <PostAnalysisButton
                      compact
                      title={`${c.code} ${c.name}`}
                      description={`${c.total.toLocaleString()} total · ${c.ransomware.toLocaleString()} ransomware · ${c.breaches.toLocaleString()} breaches`}
                      source="BreachHouse"
                    />
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export default function BreachHouse(): JSX.Element {
  const [tab, setTab] = useState<Tab>('overview');
  const { data, loading, error } = useDataFetch<Index>({ url: '/api/v1/breachhouse/', ttl: 10 * 60_000 });
  return (
    <DataPageLayout
      backTo="/threatintel"
      icon={<Home size={28} />}
      title="BreachHouse"
      description="A metadata-only mirror of breach.house public listings — ransomware victims, breaches, leads and stealer logs with actor, country, sector, discovery date and leak status. The upstream JSON API is disallowed by robots.txt and is never called."
      maxWidthClass="max-w-7xl"
    >
      <PageMeta
        title="BreachHouse — ransomware & breach metadata mirror"
        description="Ransomware victims, groups, sectors, countries, data breaches, leads and stealer logs mirrored as factual metadata with upstream deep links from breach.house public pages."
        section="Threat Intel"
        canonicalPath="/threatintel/breachhouse"
      />
      <div className="mb-5 flex flex-wrap gap-1.5" role="tablist" aria-label="BreachHouse sections">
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
      {loading && !data && <p className="text-mini font-mono text-muted">loading BreachHouse mirror…</p>}
      {error && !data && <p className="text-mini text-rose-600 dark:text-rose-400">{error}</p>}
      {data && tab === 'overview' && <Overview data={data} />}
      {(tab === 'victims' || tab === 'breaches' || tab === 'leads' || tab === 'stealers') && <LedgerTab kind={tab} />}
      {data && tab === 'groups' && <GroupsTab data={data} />}
      {data && tab === 'countries' && <CountriesTab data={data} />}
      {data && (
        <div className="mt-5 flex items-start gap-2 rounded-xl border border-line-1 bg-surface-100 p-4 text-mini leading-relaxed text-muted">
          <Info size={14} className="mt-0.5 shrink-0" />
          <span>
            {data.notes.join(' ')} Mirror built {data.generatedAt?.slice(0, 10)}.
          </span>
        </div>
      )}
    </DataPageLayout>
  );
}
