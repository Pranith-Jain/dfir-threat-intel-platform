/** RansomScope — TLP:CLEAR STIX/TAXII mirror of ransomscope.com.
 *  Only the producer's public, freely-redistributable bundle is mirrored;
 *  ransomware.live-restricted records are withheld upstream by design. */
import { useState, type JSX } from 'react';
import {
  Bug,
  ExternalLink,
  Fingerprint,
  GitBranch,
  History,
  Info,
  Radar,
  Search,
  ShieldCheck,
  Target,
  Users,
} from 'lucide-react';
import { DataPageLayout } from '../../components/DataPageLayout';
import { PageMeta } from '../../components/PageMeta';
import { useDataFetch } from '../../hooks/useDataFetch';
import { sanitizeUrl } from '../../lib/sanitize-url';
import { AiSummaryCard } from '../../components/intel/AiSummaryCard';
import { PostAnalysisButton } from '../../components/threatintel/PostAnalysisButton';

interface Upstream {
  site: string;
  stixBundle: string;
  taxiiDiscovery: string;
  rss: string;
  licence: string;
  terms: string;
  methodology: string;
  sourcePolicy: Array<{ source: string; status: string; redistribution: string }>;
}
interface Group {
  id: string;
  type: string;
  name: string;
  slug: string;
  aliases: string[];
  description: string;
  confidence: number | null;
  url: string;
}
interface Victim {
  id: string;
  name: string;
  kind: string | null;
  description: string;
  url: string;
  groupName: string | null;
  firstSeen: string | null;
  lastSeen: string | null;
  sightingCount: number;
}
interface Ioc {
  id: string;
  type: string;
  value: string;
  pattern: string;
  firstSeen: string | null;
  confidence: number | null;
  groupName: string | null;
  url: string;
}
interface Detection {
  id: string;
  name: string;
  ruleType: string;
  labels: string[];
  logic: string;
  confidence: number | null;
  groupName: string | null;
  url: string;
}
interface Cve {
  id: string;
  cveId: string;
  description: string;
  vendor: string | null;
  product: string | null;
  url: string;
  created: string | null;
  modified: string | null;
}
interface Technique {
  id: string;
  techniqueId: string;
  name: string;
  tactic: string | null;
  description: string;
  usedBy: string[];
  url: string;
}
interface Change {
  id: string;
  title: string;
  category: string;
  published: string;
  url: string;
  summary: string;
}
interface Index {
  generatedAt: string;
  upstream: Upstream;
  counts: Record<string, number>;
  groups: Group[];
  techniqueIndex: Array<Pick<Technique, 'id' | 'techniqueId' | 'name' | 'tactic' | 'url'>>;
  changelog: Change[];
  notes: string[];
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
const qParam = (q: string) => (q.trim() ? `&q=${encodeURIComponent(q.trim())}` : '');

type Tab = 'overview' | 'groups' | 'victims' | 'iocs' | 'cves' | 'detections' | 'techniques' | 'changelog';
const TABS: Array<{ id: Tab; label: string; icon: typeof Radar }> = [
  { id: 'overview', label: 'Overview', icon: Radar },
  { id: 'groups', label: 'Groups', icon: Users },
  { id: 'victims', label: 'Victims', icon: Target },
  { id: 'iocs', label: 'IOCs', icon: Fingerprint },
  { id: 'cves', label: 'CVEs', icon: Bug },
  { id: 'detections', label: 'Detections', icon: ShieldCheck },
  { id: 'techniques', label: 'Techniques', icon: GitBranch },
  { id: 'changelog', label: 'Changelog', icon: History },
];

function Overview({ data }: { data: Index }) {
  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
        <Stat label="Ransomware victims (STIX sightings)" value={data.counts.victims ?? 0} />
        <Stat label="Indicators of compromise" value={data.counts.iocs ?? 0} />
        <Stat label="Vulnerabilities (CVEs)" value={data.counts.cves ?? 0} />
        <Stat label="Detection rules" value={data.counts.detections ?? 0} />
      </div>
      <div className="rounded-xl border border-line-1 bg-surface-100 p-4">
        <h3 className="text-sm font-semibold text-heading">Redistributable by design</h3>
        <p className="mt-1.5 text-mini leading-relaxed text-muted">
          {data.upstream.licence}. Restricted ransomware.live-derived records are withheld from the producer bundle and
          are never reconstructed here.
        </p>
        <div className="mt-3 space-y-1.5">
          {data.upstream.sourcePolicy.map((s) => (
            <div key={s.source} className="flex flex-wrap items-baseline gap-x-2 text-mini">
              <span className="font-mono font-medium text-heading">{s.source}</span>
              <span
                className={
                  s.status === 'Restricted'
                    ? 'rounded bg-rose-500/10 px-1.5 py-0.5 font-mono text-rose-600 dark:text-rose-400'
                    : 'rounded bg-emerald-500/10 px-1.5 py-0.5 font-mono text-emerald-700 dark:text-emerald-300'
                }
              >
                {s.status}
              </span>
              <span className="text-muted">{s.redistribution}</span>
            </div>
          ))}
        </div>
        <div className="mt-3 flex flex-wrap gap-3 text-mini font-mono">
          {ext(data.upstream.stixBundle, 'STIX bundle')}
          {ext(data.upstream.taxiiDiscovery, 'TAXII discovery')}
          {ext(data.upstream.terms, 'Terms')}
          {ext(data.upstream.methodology, 'Methodology')}
        </div>
      </div>
      {data.changelog.length > 0 && (
        <div className="rounded-xl border border-line-1 bg-surface-100 p-4">
          <h3 className="text-sm font-semibold text-heading">Latest changelog entries</h3>
          <ul className="mt-2 space-y-2">
            {data.changelog.slice(0, 5).map((c) => (
              <li key={c.id} className="text-mini">
                <span className="font-mono text-muted">{c.published}</span>{' '}
                <span className="rounded bg-surface-200 px-1.5 py-0.5 font-mono text-muted">[{c.category}]</span>{' '}
                <span className="text-fg">{c.title}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

function GroupsTab({ data }: { data: Index }) {
  const [q, setQ] = useState('');
  const rows = data.groups.filter(
    (g) =>
      !q.trim() ||
      `${g.name} ${g.slug} ${g.aliases.join(' ')} ${g.description}`.toLowerCase().includes(q.trim().toLowerCase())
  );
  return (
    <div className="space-y-3">
      <SearchBox value={q} onChange={setQ} placeholder="Filter groups…" />
      {rows.length > 0 && (
        <AiSummaryCard
          surface="RansomScope Groups"
          dayKey={data.generatedAt?.slice(0, 10)}
          requireAdmin={false}
          autoFetch={false}
          items={rows.slice(0, 20).map((g) => ({
            title: g.name,
            body: g.description,
            source: 'RansomScope',
          }))}
        />
      )}
      <div className="grid gap-2 sm:grid-cols-2">
        {rows.map((g) => (
          <div key={g.id} className="rounded-lg border border-line-1 bg-surface-100 p-3 text-mini">
            <div className="flex items-center justify-between gap-2">
              <span className="font-medium text-heading">{g.name}</span>
              <span className="flex items-center gap-2">
                <PostAnalysisButton compact title={g.name} description={g.description} source="RansomScope" />
                {ext(g.url, 'Upstream')}
              </span>
            </div>
            <div className="mt-1 font-mono text-muted">
              {g.type} · {g.slug}
              {g.confidence != null ? ` · confidence ${g.confidence}` : ''}
            </div>
            {g.aliases.length > 0 && <div className="mt-1 text-muted">Aliases: {g.aliases.join(', ')}</div>}
            {g.description && <div className="mt-1 leading-relaxed text-muted">{g.description}</div>}
          </div>
        ))}
      </div>
      {rows.length === 0 && <p className="text-mini text-muted">No groups match.</p>}
    </div>
  );
}

function VictimsTab() {
  const [q, setQ] = useState('');
  const { data, loading, error } = useDataFetch<{ returned: number; victims: Victim[] }>({
    url: `/api/v1/ransomscope/victims?limit=200${qParam(q)}`,
    ttl: 10 * 60_000,
  });
  const rows = data?.victims ?? [];
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <SearchBox value={q} onChange={setQ} placeholder="Victim or group…" />
        {data && <span className="text-mini text-muted">{data.returned} sightings</span>}
      </div>
      {loading && !data && <p className="text-mini font-mono text-muted">loading sightings…</p>}
      {error && !data && <p className="text-mini text-rose-600 dark:text-rose-400">{error}</p>}
      {rows.length > 0 && (
        <AiSummaryCard
          surface="RansomScope Victims"
          requireAdmin={false}
          autoFetch={false}
          items={rows.slice(0, 20).map((v) => ({
            title: v.name,
            body: v.description,
            source: 'RansomScope',
          }))}
        />
      )}
      <div className="grid gap-2 sm:grid-cols-2">
        {rows.map((v) => (
          <div key={v.id} className="rounded-lg border border-line-1 bg-surface-100 p-3 text-mini">
            <div className="flex items-center justify-between gap-2">
              <span className="font-medium text-heading">{v.name}</span>
              <span className="flex items-center gap-2">
                <PostAnalysisButton
                  compact
                  title={v.name}
                  description={`${v.description} Attributed group: ${v.groupName ?? 'unattributed'}, ${v.sightingCount} sighting(s).`}
                  source="RansomScope"
                />
                {ext(v.url, 'Upstream')}
              </span>
            </div>
            <div className="mt-1 text-muted">
              {v.groupName ?? 'unattributed'} · sightings: {v.sightingCount}
              {v.firstSeen ? ` · first seen ${v.firstSeen.slice(0, 10)}` : ''}
            </div>
            {v.description && <div className="mt-1 leading-relaxed text-muted">{v.description}</div>}
          </div>
        ))}
      </div>
    </div>
  );
}

function IocsTab({ active }: { active: boolean }) {
  const [q, setQ] = useState('');
  const [type, setType] = useState('');
  const url = `/api/v1/ransomscope/iocs?limit=200${qParam(q)}${type ? `&type=${encodeURIComponent(type)}` : ''}`;
  const { data, loading, error } = useDataFetch<{ returned: number; iocs: Ioc[] }>({
    url: active ? url : null,
    ttl: 10 * 60_000,
  });
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <SearchBox value={q} onChange={setQ} placeholder="IOC value or group…" />
        <select
          value={type}
          onChange={(e) => setType(e.target.value)}
          className="rounded-lg border border-line-1 bg-surface-100 px-2 py-1.5 text-mini text-fg"
        >
          <option value="">all types</option>
          {['sha256', 'sha1', 'md5', 'ip', 'domain', 'url'].map((t) => (
            <option key={t} value={t}>
              {t}
            </option>
          ))}
        </select>
        {data && <span className="text-mini text-muted">{data.returned} IOCs</span>}
      </div>
      {loading && !data && <p className="text-mini font-mono text-muted">loading indicators…</p>}
      {error && !data && <p className="text-mini text-rose-600 dark:text-rose-400">{error}</p>}
      {data && data.iocs.length > 0 && (
        <AiSummaryCard
          surface="RansomScope IOCs"
          requireAdmin={false}
          autoFetch={false}
          items={data.iocs.slice(0, 20).map((i) => ({
            title: i.value,
            body: `${i.type} indicator${i.groupName ? ` attributed to ${i.groupName}` : ''}${i.pattern ? ` (${i.pattern})` : ''}`,
            source: 'RansomScope',
          }))}
        />
      )}
      {data && (
        <div className="overflow-x-auto rounded-lg border border-line-1">
          <table className="w-full text-mini">
            <thead className="bg-surface-200 text-muted">
              <tr>
                {['Type', 'Value', 'Group', 'First seen', ''].map((h) => (
                  <th key={h} className="px-3 py-2 text-left font-medium">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {data.iocs.map((i) => (
                <tr key={i.id} className="border-t border-line-1 hover:bg-surface-100">
                  <td className="px-3 py-2 font-mono text-muted">{i.type}</td>
                  <td className="max-w-[420px] truncate px-3 py-2 font-mono text-fg" title={i.pattern || i.value}>
                    {i.value}
                  </td>
                  <td className="px-3 py-2 text-muted">{i.groupName ?? '—'}</td>
                  <td className="px-3 py-2 font-mono text-muted">{i.firstSeen?.slice(0, 10) ?? '—'}</td>
                  <td className="px-3 py-2">
                    <span className="flex items-center gap-2">
                      <PostAnalysisButton
                        compact
                        title={i.value}
                        description={`${i.type} indicator${i.groupName ? ` attributed to ${i.groupName}` : ''}${i.pattern ? ` (${i.pattern})` : ''}`}
                        source="RansomScope"
                      />
                      {ext(i.url, 'Upstream')}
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

function CvesTab({ active }: { active: boolean }) {
  const [q, setQ] = useState('');
  const { data, loading, error } = useDataFetch<{ returned: number; cves: Cve[] }>({
    url: active ? `/api/v1/ransomscope/cves?limit=200${qParam(q)}` : null,
    ttl: 10 * 60_000,
  });
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <SearchBox value={q} onChange={setQ} placeholder="CVE id, vendor or product…" />
        {data && <span className="text-mini text-muted">{data.returned} CVEs</span>}
      </div>
      {loading && !data && <p className="text-mini font-mono text-muted">loading CVEs…</p>}
      {error && !data && <p className="text-mini text-rose-600 dark:text-rose-400">{error}</p>}
      {(data?.cves ?? []).length > 0 && (
        <AiSummaryCard
          surface="RansomScope CVEs"
          requireAdmin={false}
          autoFetch={false}
          items={(data?.cves ?? []).slice(0, 20).map((c) => ({
            title: c.cveId,
            body: c.description,
            source: 'RansomScope',
          }))}
        />
      )}
      <div className="grid gap-2 sm:grid-cols-2">
        {(data?.cves ?? []).map((c) => (
          <div key={c.id} className="rounded-lg border border-line-1 bg-surface-100 p-3 text-mini">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono font-medium text-heading">{c.cveId}</span>
              <span className="flex items-center gap-2">
                <PostAnalysisButton compact title={c.cveId} description={c.description} source="RansomScope" />
                {ext(c.url, 'NVD')}
              </span>
            </div>
            <div className="mt-1 font-mono text-muted">{[c.vendor, c.product].filter(Boolean).join(' / ') || '—'}</div>
            {c.description && <p className="mt-1 leading-relaxed text-muted">{c.description}</p>}
          </div>
        ))}
      </div>
    </div>
  );
}

function DetectionsTab({ active }: { active: boolean }) {
  const [q, setQ] = useState('');
  const { data, loading, error } = useDataFetch<{ returned: number; detections: Detection[] }>({
    url: active ? `/api/v1/ransomscope/detections?limit=200${qParam(q)}` : null,
    ttl: 10 * 60_000,
  });
  const [open, setOpen] = useState<string | null>(null);
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <SearchBox value={q} onChange={setQ} placeholder="Rule name or group…" />
        {data && <span className="text-mini text-muted">{data.returned} rules</span>}
      </div>
      {loading && !data && <p className="text-mini font-mono text-muted">loading detection rules…</p>}
      {error && !data && <p className="text-mini text-rose-600 dark:text-rose-400">{error}</p>}
      {(data?.detections ?? []).length > 0 && (
        <AiSummaryCard
          surface="RansomScope Detections"
          requireAdmin={false}
          autoFetch={false}
          items={(data?.detections ?? []).slice(0, 20).map((d) => ({
            title: d.name,
            body: `${d.ruleType} detection rule${d.groupName ? ` for ${d.groupName}` : ''}.`,
            source: 'RansomScope',
          }))}
        />
      )}
      <div className="space-y-2">
        {(data?.detections ?? []).map((d) => (
          <div key={d.id} className="rounded-lg border border-line-1 bg-surface-100 p-3 text-mini">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <button
                type="button"
                onClick={() => setOpen(open === d.id ? null : d.id)}
                className="font-medium text-heading hover:underline"
              >
                {d.name}
              </button>
              <span className="flex items-center gap-2">
                <span className="rounded bg-surface-200 px-1.5 py-0.5 font-mono text-muted">{d.ruleType}</span>
                {d.groupName && <span className="text-muted">{d.groupName}</span>}
                <PostAnalysisButton
                  compact
                  title={d.name}
                  description={`${d.ruleType} detection rule${d.groupName ? ` for ${d.groupName}` : ''}.`}
                  source="RansomScope"
                />
                {ext(d.url, 'Upstream')}
              </span>
            </div>
            {open === d.id && (
              <pre className="mt-2 max-h-72 overflow-auto whitespace-pre-wrap rounded bg-surface-200 p-3 font-mono text-mini text-fg">
                {d.logic}
              </pre>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

function TechniquesTab({ data }: { data: Index }) {
  const [q, setQ] = useState('');
  const rows = data.techniqueIndex.filter(
    (t) => !q.trim() || `${t.techniqueId} ${t.name} ${t.tactic ?? ''}`.toLowerCase().includes(q.trim().toLowerCase())
  );
  return (
    <div className="space-y-3">
      <SearchBox value={q} onChange={setQ} placeholder="Technique id, name or tactic…" />
      {rows.length > 0 && (
        <AiSummaryCard
          surface="RansomScope Techniques"
          dayKey={data.generatedAt?.slice(0, 10)}
          requireAdmin={false}
          autoFetch={false}
          items={rows.slice(0, 20).map((t) => ({
            title: `${t.techniqueId} ${t.name}`,
            body: t.tactic ?? '',
            source: 'RansomScope',
          }))}
        />
      )}
      <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
        {rows.map((t) => (
          <div key={t.id} className="rounded-lg border border-line-1 bg-surface-100 p-3 text-mini">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono font-medium text-heading">{t.techniqueId}</span>
              <span className="flex items-center gap-2">
                <PostAnalysisButton
                  compact
                  title={`${t.techniqueId} ${t.name}`}
                  description={t.tactic ?? ''}
                  source="RansomScope"
                />
                {ext(t.url, 'ATT&CK')}
              </span>
            </div>
            <div className="mt-1 font-medium text-fg">{t.name}</div>
            <div className="mt-0.5 text-muted">{t.tactic ?? '—'}</div>
          </div>
        ))}
      </div>
      {rows.length === 0 && <p className="text-mini text-muted">No techniques match.</p>}
    </div>
  );
}

function ChangelogTab({ active }: { active: boolean }) {
  const [q, setQ] = useState('');
  const { data, loading, error } = useDataFetch<{ returned: number; changelog: Change[] }>({
    url: active ? `/api/v1/ransomscope/changelog?limit=100${qParam(q)}` : null,
    ttl: 10 * 60_000,
  });
  const rows = data?.changelog ?? [];
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <SearchBox value={q} onChange={setQ} placeholder="Filter entries…" />
        {data && <span className="text-mini text-muted">{data.returned} entries</span>}
      </div>
      {loading && !data && <p className="text-mini font-mono text-muted">loading changelog…</p>}
      {error && !data && <p className="text-mini text-rose-600 dark:text-rose-400">{error}</p>}
      {rows.length > 0 && (
        <AiSummaryCard
          surface="RansomScope Changelog"
          requireAdmin={false}
          autoFetch={false}
          items={rows.slice(0, 20).map((c) => ({
            title: c.title,
            body: c.summary,
            source: 'RansomScope',
          }))}
        />
      )}
      <ul className="space-y-2">
        {rows.map((c) => (
          <li key={c.id} className="rounded-lg border border-line-1 bg-surface-100 p-3 text-mini">
            <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
              <span className="font-mono text-muted">{c.published}</span>
              <span className="rounded bg-surface-200 px-1.5 py-0.5 font-mono text-muted">[{c.category}]</span>
              <span className="font-medium text-heading">{c.title}</span>
              {ext(c.url, 'Upstream')}
              <PostAnalysisButton compact title={c.title} description={c.summary} source="RansomScope" />
            </div>
            {c.summary && <p className="mt-1 leading-relaxed text-muted">{c.summary}</p>}
          </li>
        ))}
      </ul>
    </div>
  );
}

export default function RansomScope(): JSX.Element {
  const [tab, setTab] = useState<Tab>('overview');
  const { data, loading, error } = useDataFetch<Index>({ url: '/api/v1/ransomscope/', ttl: 10 * 60_000 });
  return (
    <DataPageLayout
      backTo="/threatintel"
      icon={<Radar size={28} />}
      title="RansomScope"
      description="A TLP:CLEAR mirror of ransomscope.com's public STIX 2.1 bundle and RSS changelog — ransomware groups, sightings, IOCs, CVEs, detection rules and ATT&CK techniques. Restricted-source records are withheld upstream by design."
      maxWidthClass="max-w-7xl"
    >
      <PageMeta
        title="RansomScope — TLP:CLEAR ransomware STIX mirror"
        description="Ransomware groups, victim sightings, ThreatFox IOCs, CVEs, KQL/Sigma/YARA detections and MITRE techniques mirrored from RansomScope's public TLP:CLEAR feed."
        section="Threat Intel"
        canonicalPath="/threatintel/ransomscope"
      />
      <div className="mb-5 flex flex-wrap gap-1.5" role="tablist" aria-label="RansomScope sections">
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
      {loading && !data && <p className="text-mini font-mono text-muted">loading RansomScope mirror…</p>}
      {error && !data && <p className="text-mini text-rose-600 dark:text-rose-400">{error}</p>}
      {data && tab === 'overview' && <Overview data={data} />}
      {data && tab === 'groups' && <GroupsTab data={data} />}
      {tab === 'victims' && <VictimsTab />}
      {tab === 'iocs' && <IocsTab active />}
      {tab === 'cves' && <CvesTab active />}
      {tab === 'detections' && <DetectionsTab active />}
      {data && tab === 'techniques' && <TechniquesTab data={data} />}
      {tab === 'changelog' && <ChangelogTab active />}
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
