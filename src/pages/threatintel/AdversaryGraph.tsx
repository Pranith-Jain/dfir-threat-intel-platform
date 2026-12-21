import { useEffect, useMemo, useState } from 'react';
import { BookOpen, ExternalLink, FileText, GitBranch, Layers, ShieldAlert } from 'lucide-react';
import { DataPageLayout } from '../../components/DataPageLayout';
import { errMessage } from '../../lib/log';

/**
 * 1200km / AdversaryGraph / Threat Matrix — metadata-only reference page.
 *
 * The upstream site repository publishes no reuse licence and AdversaryGraph
 * carries the Personal Use License, so this page mirrors factual metadata only
 * (versions, capability names, counts, link labels, short descriptions) with a
 * deep link to every canonical upstream page. No upstream code, CSS, images or
 * article bodies are copied.
 *
 * Data: public/data/adversarygraph/index.json (scripts/sync-adversarygraph.mjs)
 */

interface AgLink {
  label: string;
  url: string;
  primary: boolean;
}
interface AgResearchItem {
  id: string;
  title: string;
  url: string;
  question: string;
  facts: Record<string, string>;
  links: AgLink[];
}
interface AgDocSite {
  eyebrow: string;
  title: string;
  description: string;
  links: AgLink[];
}
interface AgRepo {
  name: string;
  url: string;
  private: boolean;
  description: string;
  tags: string[];
  links: AgLink[];
}
interface AgGuide {
  section: string;
  title: string;
  url: string;
  description: string;
  tags: string[];
}
interface Index {
  generatedAt: string;
  upstream: {
    site: string;
    siteRepo: string;
    siteLicense: string;
    adversaryGraphRepo: string;
    adversaryGraphLicense: string;
    docsUrl: string;
    threatMatrixUrl: string;
    ctiUrl: string;
  };
  site: { name: string; description: string; author: string; jobTitle: string; employer: string; location: string };
  adversarygraph: {
    name: string;
    latestRelease: string | null;
    latestReleaseTag: string | null;
    releasePublishedAt: string | null;
    operatingSystem: string;
    repositoryUrl: string;
    documentationUrl: string;
    license: { name?: string; url?: string };
    capabilities: {
      version: string | null;
      publicWeb: string[];
      selfHostedDocker: string[];
      links: Record<string, string>;
    };
    boundary: string;
  };
  threatMatrix: {
    name: string;
    alias: string;
    url: string;
    relationship: string;
    supersededAliases: string[];
    frameworks: string[];
    techniquePages: number | null;
    actorPages: number | null;
    entityPages: number | null;
    verifiedAt: string | null;
    dataModel: string;
  };
  portfolio: Array<{ name: string; type: string; status: string; canonical_url: string }>;
  research: AgResearchItem[];
  docs: AgDocSite[];
  repos: AgRepo[];
  guides: AgGuide[];
  counts: { research: number; docs: number; repos: number; guides: number };
}

const TABS = ['overview', 'research', 'guides', 'docs'] as const;
type Tab = (typeof TABS)[number];
const TAB_LABELS: Record<Tab, string> = {
  overview: 'Overview',
  research: 'Research',
  guides: 'Guides',
  docs: 'Docs & Repos',
};

function ExternalAnchor({ href, children, className }: { href: string; children: React.ReactNode; className?: string }) {
  return (
    <a href={href} target="_blank" rel="noopener noreferrer" className={className ?? 'underline hover:text-sky-500'}>
      {children}
    </a>
  );
}

export default function AdversaryGraph(): JSX.Element {
  const [tab, setTab] = useState<Tab>('overview');
  const [data, setData] = useState<Index | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [guideQuery, setGuideQuery] = useState('');
  const [guideSection, setGuideSection] = useState('all');

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await fetch('/data/adversarygraph/index.json', { signal: AbortSignal.timeout(15000) });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const json = (await res.json()) as Index;
        if (!cancelled) setData(json);
      } catch (e) {
        if (!cancelled) setError(errMessage(e, 'Failed to load AdversaryGraph data'));
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const sections = useMemo(() => [...new Set((data?.guides || []).map((g) => g.section))], [data]);
  const filteredGuides = useMemo(() => {
    const q = guideQuery.trim().toLowerCase();
    return (data?.guides || []).filter((g) => {
      if (guideSection !== 'all' && g.section !== guideSection) return false;
      if (!q) return true;
      return `${g.title} ${g.description} ${g.tags.join(' ')}`.toLowerCase().includes(q);
    });
  }, [data, guideQuery, guideSection]);

  return (
    <DataPageLayout
      backTo="/threatintel/ai-security"
      icon={<Layers size={28} />}
      title="AdversaryGraph & Threat Matrix"
      description={
        <span className="inline-flex flex-wrap items-center gap-2">
          <span className="px-2 py-1 rounded bg-sky-500/10 border border-sky-500/20 text-sky-700 dark:text-sky-300 text-xs font-mono">
            1200km CTI research
          </span>
          <span className="px-2 py-1 rounded bg-surface-300 border border-line-1 text-xs font-mono text-muted">
            Metadata-only mirror
          </span>
          {data?.adversarygraph.latestRelease && (
            <span className="px-2 py-1 rounded bg-surface-300 border border-line-1 text-xs font-mono text-muted">
              AdversaryGraph {data.adversarygraph.latestRelease}
            </span>
          )}
        </span>
      }
      maxWidthClass="max-w-6xl"
      error={error}
      loading={!data && !error}
    >
      {data && (
        <>
          <div className="rounded-xl bg-amber-500/10 border border-amber-500/30 p-3 text-xs text-amber-800 dark:text-amber-200 leading-relaxed mb-4">
            <ShieldAlert size={13} className="inline mr-1.5 -mt-0.5" />
            {data.upstream.siteLicense} Source:{' '}
            <ExternalAnchor href={data.upstream.ctiUrl}>{data.upstream.ctiUrl}</ExternalAnchor>. Reference page for{' '}
            <ExternalAnchor href={data.upstream.adversaryGraphRepo}>AdversaryGraph</ExternalAnchor>,{' '}
            <ExternalAnchor href={data.upstream.threatMatrixUrl}>Threat Matrix</ExternalAnchor> and the 1200km CTI
            research index.
          </div>

          <div className="flex flex-wrap gap-1.5 mb-5">
            {TABS.map((t) => (
              <button
                key={t}
                onClick={() => setTab(t)}
                className={`px-3 py-1.5 rounded-lg text-xs font-mono transition-colors ${
                  tab === t
                    ? 'bg-sky-500 text-on-fill font-bold'
                    : 'bg-surface-100 border border-line-1 text-muted hover:text-heading'
                }`}
              >
                {TAB_LABELS[t]}
              </button>
            ))}
          </div>

          {tab === 'overview' && (
            <div className="space-y-5">
              <div className="grid md:grid-cols-2 gap-4">
                <div className="rounded-xl bg-surface-100 border border-line-1 p-4">
                  <div className="font-mono text-[11px] tracking-widest text-muted mb-2">ADVERSARYGRAPH</div>
                  <div className="text-lg font-bold text-heading">{data.adversarygraph.name}</div>
                  <p className="text-sm text-muted mt-1">{data.adversarygraph.boundary}</p>
                  <dl className="mt-3 grid grid-cols-[auto,1fr] gap-x-3 gap-y-1 text-xs font-mono">
                    <dt className="text-muted">Release</dt>
                    <dd className="text-heading">{data.adversarygraph.latestRelease || '-'}</dd>
                    <dt className="text-muted">Licence</dt>
                    <dd className="text-heading">{data.adversarygraph.license?.name || '-'}</dd>
                    <dt className="text-muted">Platform</dt>
                    <dd className="text-heading">{data.adversarygraph.operatingSystem}</dd>
                    <dt className="text-muted">Docs</dt>
                    <dd>
                      <ExternalAnchor href={data.adversarygraph.documentationUrl}>
                        {data.adversarygraph.documentationUrl}
                      </ExternalAnchor>
                    </dd>
                    <dt className="text-muted">Repo</dt>
                    <dd>
                      <ExternalAnchor href={data.adversarygraph.repositoryUrl}>
                        {data.adversarygraph.repositoryUrl}
                      </ExternalAnchor>
                    </dd>
                  </dl>
                </div>

                <div className="rounded-xl bg-surface-100 border border-line-1 p-4">
                  <div className="font-mono text-[11px] tracking-widest text-muted mb-2">THREAT MATRIX</div>
                  <div className="text-lg font-bold text-heading">{data.threatMatrix.name}</div>
                  <p className="text-sm text-muted mt-1">{data.threatMatrix.relationship}</p>
                  <div className="grid grid-cols-3 gap-2 mt-3">
                    <div className="rounded-lg bg-surface-200/60 p-2">
                      <div className="text-[10px] font-mono text-muted">TECHNIQUE PAGES</div>
                      <div className="text-xl font-bold text-heading">{data.threatMatrix.techniquePages ?? '-'}</div>
                    </div>
                    <div className="rounded-lg bg-surface-200/60 p-2">
                      <div className="text-[10px] font-mono text-muted">ACTOR PAGES</div>
                      <div className="text-xl font-bold text-heading">{data.threatMatrix.actorPages ?? '-'}</div>
                    </div>
                    <div className="rounded-lg bg-surface-200/60 p-2">
                      <div className="text-[10px] font-mono text-muted">ENTITY PAGES</div>
                      <div className="text-xl font-bold text-heading">{data.threatMatrix.entityPages ?? '-'}</div>
                    </div>
                  </div>
                  <p className="text-xs text-muted mt-3">
                    Frameworks: {data.threatMatrix.frameworks.join(', ')}. Data model: {data.threatMatrix.dataModel}.
                  </p>
                  <div className="mt-3 flex flex-wrap gap-2 text-xs font-mono">
                    <ExternalAnchor href={data.threatMatrix.url} className="underline hover:text-sky-500">
                      Open Threat Matrix →
                    </ExternalAnchor>
                    <ExternalAnchor href={data.upstream.ctiUrl} className="underline hover:text-sky-500">
                      CTI research index →
                    </ExternalAnchor>
                  </div>
                </div>
              </div>

              <div className="grid md:grid-cols-2 gap-4">
                <div className="rounded-xl bg-surface-100 border border-line-1 p-4">
                  <div className="font-mono text-[11px] tracking-widest text-muted mb-2">
                    PUBLIC WORKSPACE CAPABILITIES
                  </div>
                  <ul className="space-y-1.5 text-sm text-muted list-disc pl-4">
                    {data.adversarygraph.capabilities.publicWeb.map((c) => (
                      <li key={c}>{c}</li>
                    ))}
                  </ul>
                </div>
                <div className="rounded-xl bg-surface-100 border border-line-1 p-4">
                  <div className="font-mono text-[11px] tracking-widest text-muted mb-2">
                    SELF-HOSTED DOCKER CAPABILITIES
                  </div>
                  <ul className="space-y-1.5 text-sm text-muted list-disc pl-4">
                    {data.adversarygraph.capabilities.selfHostedDocker.map((c) => (
                      <li key={c}>{c}</li>
                    ))}
                  </ul>
                </div>
              </div>

              <div className="rounded-xl bg-surface-100 border border-line-1 p-4">
                <div className="font-mono text-[11px] tracking-widest text-muted mb-2">RELATED INTEGRATIONS</div>
                <p className="text-sm text-muted">
                  ARTEX is the AI-nexus intrusion set tracked by the platform. See the{' '}
                  <a href="/threatintel/artex" className="underline hover:text-sky-500">
                    ARTEX Intel Tracker
                  </a>{' '}
                  for event timelines and the MIT-licensed{' '}
                  <ExternalAnchor
                    href="https://github.com/intel-sauron-ai/artex_intel"
                    className="underline hover:text-sky-500"
                  >
                    intel-sauron-ai/artex_intel
                  </ExternalAnchor>{' '}
                  IOC feed.
                </p>
              </div>
            </div>
          )}

          {tab === 'research' && (
            <div className="space-y-3">
              <p className="text-xs font-mono text-muted">
                {data.research.length} evidence-backed starting points from the 1200km CTI index. Metadata and deep links
                only.
              </p>
              {data.research.map((r) => (
                <div key={r.id} className="rounded-xl bg-surface-100 border border-line-1 p-4">
                  <div className="flex items-start justify-between gap-3">
                    <h3 className="text-base font-bold text-heading">{r.title}</h3>
                    <ExternalAnchor href={r.links.find((l) => l.primary)?.url || r.url}>
                      <ExternalLink size={14} />
                    </ExternalAnchor>
                  </div>
                  {r.question && <p className="text-sm text-sky-700 dark:text-sky-300 mt-1">{r.question}</p>}
                  <dl className="mt-3 grid grid-cols-[8rem,1fr] gap-x-3 gap-y-1.5 text-xs">
                    {Object.entries(r.facts).map(([k, v]) => (
                      <div key={k} className="contents">
                        <dt className="font-mono uppercase tracking-wider text-[10px] text-muted">{k}</dt>
                        <dd className="text-muted">{v}</dd>
                      </div>
                    ))}
                  </dl>
                  {r.links.length > 0 && (
                    <div className="mt-3 flex flex-wrap gap-3 text-xs font-mono">
                      {r.links.map((l) => (
                        <ExternalAnchor key={l.url} href={l.url}>
                          {l.label} →
                        </ExternalAnchor>
                      ))}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}

          {tab === 'guides' && (
            <div className="space-y-4">
              <div className="flex flex-wrap gap-2 items-center">
                <input
                  value={guideQuery}
                  onChange={(e) => setGuideQuery(e.target.value)}
                  placeholder="Search guides..."
                  className="flex-1 min-w-56 px-3 py-2 rounded-lg bg-surface-100 border border-line-1 text-sm font-mono text-heading placeholder:text-muted/60"
                />
                <select
                  value={guideSection}
                  onChange={(e) => setGuideSection(e.target.value)}
                  className="px-3 py-2 rounded-lg bg-surface-100 border border-line-1 text-xs font-mono text-heading"
                >
                  <option value="all">All sections ({data.guides.length})</option>
                  {sections.map((s) => (
                    <option key={s} value={s}>
                      {s}
                    </option>
                  ))}
                </select>
              </div>
              <div className="text-xs font-mono text-muted">
                {filteredGuides.length} of {data.guides.length} guides
              </div>
              <div className="space-y-2">
                {filteredGuides.map((g) => (
                  <div key={`${g.section}-${g.url}-${g.title}`} className="rounded-xl bg-surface-100 border border-line-1 p-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="px-1.5 py-0.5 rounded bg-surface-300 border border-line-1 text-[10px] font-mono text-muted">
                        {g.section}
                      </span>
                      {g.tags.map((t) => (
                        <span key={t} className="text-[10px] font-mono text-sky-700 dark:text-sky-300">
                          #{t}
                        </span>
                      ))}
                    </div>
                    <ExternalAnchor href={g.url} className="block text-sm font-bold text-heading hover:text-sky-500 mt-1">
                      {g.title}
                    </ExternalAnchor>
                    <p className="text-xs text-muted mt-1">{g.description}</p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {tab === 'docs' && (
            <div className="space-y-5">
              <div>
                <div className="font-mono text-[11px] tracking-widest text-muted mb-2 flex items-center gap-1.5">
                  <BookOpen size={12} /> DOCUMENTATION SITES ({data.docs.length})
                </div>
                <div className="grid md:grid-cols-2 gap-3">
                  {data.docs.map((d) => (
                    <div key={d.title} className="rounded-xl bg-surface-100 border border-line-1 p-4">
                      <div className="text-[10px] font-mono uppercase tracking-wider text-sky-700 dark:text-sky-300">
                        {d.eyebrow}
                      </div>
                      <div className="text-sm font-bold text-heading mt-1">{d.title}</div>
                      <p className="text-xs text-muted mt-1">{d.description}</p>
                      {d.links.length > 0 && (
                        <div className="mt-2 flex flex-wrap gap-3 text-xs font-mono">
                          {d.links.map((l) => (
                            <ExternalAnchor key={l.url} href={l.url}>
                              {l.label} →
                            </ExternalAnchor>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>

              <div>
                <div className="font-mono text-[11px] tracking-widest text-muted mb-2 flex items-center gap-1.5">
                  <GitBranch size={12} /> GIT REPOSITORIES ({data.repos.length})
                </div>
                <div className="space-y-2">
                  {data.repos.map((r) => (
                    <div key={r.name} className="rounded-xl bg-surface-100 border border-line-1 p-3">
                      <div className="flex flex-wrap items-center gap-2">
                        {r.url ? (
                          <ExternalAnchor href={r.url} className="text-sm font-bold text-heading hover:text-sky-500">
                            {r.name}
                          </ExternalAnchor>
                        ) : (
                          <span className="text-sm font-bold text-heading">{r.name}</span>
                        )}
                        {r.private && (
                          <span className="text-[10px] font-mono text-amber-700 dark:text-amber-300">private</span>
                        )}
                        {r.tags.map((t) => (
                          <span
                            key={t}
                            className="px-1.5 py-0.5 rounded bg-surface-300 border border-line-1 text-[10px] font-mono text-muted"
                          >
                            {t}
                          </span>
                        ))}
                      </div>
                      <p className="text-xs text-muted mt-1">{r.description}</p>
                    </div>
                  ))}
                </div>
              </div>

              <div className="rounded-xl bg-surface-100 border border-line-1 p-4">
                <div className="font-mono text-[11px] tracking-widest text-muted mb-2 flex items-center gap-1.5">
                  <FileText size={12} /> PORTFOLIO REGISTRY
                </div>
                <ul className="space-y-1 text-xs font-mono text-muted">
                  {data.portfolio.map((p) => (
                    <li key={`${p.name}-${p.canonical_url}`}>
                      <ExternalAnchor href={p.canonical_url} className="text-heading hover:text-sky-500">
                        {p.name}
                      </ExternalAnchor>{' '}
                      — {p.type} · {p.status}
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          )}

          <div className="mt-8 pt-4 border-t border-line-1 text-[11px] font-mono text-muted leading-relaxed">
            Metadata mirrored from{' '}
            <ExternalAnchor href={data.upstream.site}>{data.upstream.site}</ExternalAnchor> (CTI index, product facts and
            platform capability lists). No reuse licence upstream: only factual metadata and deep links are stored. Synced{' '}
            {data.generatedAt ? new Date(data.generatedAt).toISOString().slice(0, 16).replace('T', ' ') : ''} UTC.
          </div>
        </>
      )}
    </DataPageLayout>
  );
}
