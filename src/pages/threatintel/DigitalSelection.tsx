/**
 * Digital Selection — an original, in-design-system replica of the catalog at
 * https://digitalselection.io/#tools (catalog content CC BY 4.0, "Digital
 * Selection, curated by Dina Sadek"). No upstream code, CSS, fonts, images or
 * prose bodies are vendored: every entry deep-links its own provider and the
 * attribution stays visible on every tab.
 *
 * Reads the replicated manifest through the platform API:
 *   GET /api/v1/digital-selection/                → facets, counts, workflows, prose
 *   GET /api/v1/digital-selection/entries?...     → paginated slim rows
 *   GET /api/v1/digital-selection/entries/:id     → full entry (drawer, on demand)
 *   GET /api/v1/digital-selection/workflows/:id   → one workflow with step ids
 *   GET /api/v1/digital-selection/ethics | /about → mirrored prose blocks
 *
 * The URL hash (#tools, #dirs, #records, #tasks, #ethics, #about) drives the
 * active tab, like upstream. Nothing in this catalog is ranked — workflow
 * steps are plain name/subcategory matches in catalog order.
 */
import { useCallback, useEffect, useMemo, useRef, useState, type JSX, type MutableRefObject } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import {
  ArrowRight,
  ArrowUpRight,
  BookOpen,
  ChevronDown,
  Compass,
  Database,
  ExternalLink,
  Filter,
  Globe2,
  Info,
  Layers,
  ListFilter,
  Search,
  ShieldCheck,
  Sparkles,
  X,
} from 'lucide-react';
import { Github } from '../../components/brand-icons';
import { DataPageLayout } from '../../components/DataPageLayout';
import { AiSummaryCard } from '../../components/intel/AiSummaryCard';
import { PageMeta } from '../../components/PageMeta';
import { PostAnalysisButton } from '../../components/threatintel/PostAnalysisButton';
import { Drawer } from '../../components/ui/Drawer';
import { useDataFetch } from '../../hooks/useDataFetch';
import { api } from '../../lib/api-client';
import { sanitizeUrl } from '../../lib/sanitize-url';

/* ------------------------------------------------------------------ types */

interface Facet {
  name: string;
  count: number;
}

interface WorkflowStepMeta {
  label: string;
  categories: string[];
  count: number;
}

interface WorkflowMeta {
  id: string;
  name: string;
  audience: string;
  guardrail: string;
  resourceCount: number;
  steps: WorkflowStepMeta[];
}

interface WorkflowStepDetail {
  label: string;
  categories: string[];
  matches: string[];
}

interface WorkflowDetail {
  id: string;
  name: string;
  audience: string;
  guardrail: string;
  resourceCount: number;
  steps: WorkflowStepDetail[];
}

interface ProseRow {
  term: string;
  text: string;
  url?: string | null;
}

interface ProseLegend {
  term: string;
  text: string;
}

interface ProseBlock {
  heading: string;
  paragraphs: string[];
  bullets: string[];
  rows: ProseRow[];
  legend: ProseLegend[];
}

interface Prose {
  title: string;
  intro: string;
  blocks: ProseBlock[];
}

interface Index {
  generatedAt: string;
  source: string;
  sourceUrl: string;
  license: string;
  curator: string;
  counts: {
    entries: number;
    tools: number;
    github: number;
    frameworks: number;
    records: number;
    platforms: number;
    workflows: number;
    catalogs: number;
    categories: number;
    bySection: Record<string, number>;
    byCostGroup: Record<string, number>;
  };
  facets: {
    categories: Facet[];
    subcategories: Facet[];
    platforms: Facet[];
    costs: Facet[];
    countries: Facet[];
    states: Facet[];
  };
  workflows: WorkflowMeta[];
  catalogs: Array<{ name: string; url: string }>;
  ethics: Prose;
  about: Prose;
  buckets: Record<string, number>;
}

interface SlimEntry {
  id: string;
  name: string;
  url: string;
  section: string;
  category: string;
  subcategory: string | null;
  cost: string | null;
  costGroup: string;
  platforms: string[];
  country: string | null;
  state: string | null;
  bucket: string;
}

/** Full body — most fields are optional because different sections (tool,
 *  GitHub repo, public record) carry different metadata. */
interface FullEntry extends SlimEntry {
  categories: string[];
  subcategories: string[];
  costDetail: string | null;
  multiPlatform: boolean;
  platformFlags: string[];
  license: string | null;
  citing: string | null;
  usage: string | null;
  lastChecked: string | null;
  also: Array<string | { name?: string; url?: string; label?: string }>;
  files: unknown;
  location: string | null;
  region: string | null;
  languages: string[];
  owner: string | null;
  city: string | null;
  countryOfOrigin: string | null;
  activeSince: string | null;
  accountRequired: string | null;
  whatItDoes: string | null;
  notes: string | null;
}

interface EntriesResponse {
  count: number;
  total: number;
  entries: SlimEntry[];
}

type Tab = 'tools' | 'dirs' | 'records' | 'tasks' | 'ethics' | 'about';
type ResolvedEntry = { id: string; name: string; url: string };

/* -------------------------------------------------------------- constants */

const HASH_TO_TAB: Record<string, Tab> = {
  tools: 'tools',
  dirs: 'dirs',
  records: 'records',
  tasks: 'tasks',
  ethics: 'ethics',
  about: 'about',
};

const TABS: Array<{ id: Tab; label: string; icon: typeof Compass }> = [
  { id: 'tools', label: 'Tools', icon: Globe2 },
  { id: 'dirs', label: 'Frameworks & Toolkits', icon: BookOpen },
  { id: 'records', label: 'Public Resources & Records', icon: Database },
  { id: 'tasks', label: 'What to Use for What', icon: Sparkles },
  { id: 'ethics', label: 'Ethics', icon: ShieldCheck },
  { id: 'about', label: 'About', icon: Info },
];

const SECTION_LABEL: Record<string, string> = {
  tool: 'Tool',
  gh: 'GitHub resource',
  dir: 'Framework / toolkit',
  records: 'Public record',
  platform: 'Platform',
};

/** Coloured stripe is keyed by category (not by tier — nothing is ranked). */
const CATEGORY_COLORS = [
  'border-l-sky-500',
  'border-l-emerald-500',
  'border-l-violet-500',
  'border-l-amber-500',
  'border-l-rose-500',
  'border-l-cyan-500',
  'border-l-fuchsia-500',
  'border-l-lime-500',
  'border-l-orange-500',
  'border-l-indigo-500',
];

const SECTION_ICON: Record<string, typeof Globe2> = {
  tool: Globe2,
  gh: Github,
  dir: BookOpen,
  records: Database,
  platform: Layers,
};

const COST_STYLE: Record<string, string> = {
  free: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
  open: 'border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300',
  freemium: 'border-violet-500/40 bg-violet-500/10 text-violet-700 dark:text-violet-300',
  paid: 'border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300',
  unv: 'border-line-2 bg-surface-200 text-muted',
};

/** "Paid" covers the upstream Paid / Enterprise / Restricted values — all three
 *  collapse into the same costGroup in the mirrored manifest. */
const COST_CHIPS: Array<{ value: string; label: string }> = [
  { value: 'free', label: 'Free' },
  { value: 'open', label: 'Open-source' },
  { value: 'freemium', label: 'Freemium' },
  { value: 'paid', label: 'Paid · enterprise · restricted' },
  { value: 'unv', label: 'Unverified' },
];

const START_POINTS: Array<{ label: string; q: string }> = [
  { label: 'Username', q: 'username' },
  { label: 'Email address', q: 'email' },
  { label: 'Phone number', q: 'phone' },
  { label: 'Domain or website', q: 'domain' },
  { label: 'IP address', q: 'ip address' },
  { label: 'File hash or sample', q: 'hash' },
  { label: 'Image', q: 'image' },
  { label: 'Video', q: 'video' },
  { label: 'Place or coordinates', q: 'geolocation' },
  { label: 'Crypto wallet', q: 'crypto' },
  { label: 'Ship or aircraft', q: 'ship' },
  { label: 'Company', q: 'company' },
  { label: 'Threat actor', q: 'threat actor' },
];

const PAGE_SIZE = 60;
const MAX_STEP_CHIPS = 24;

const inputCls =
  'w-full rounded-xl border border-line-1 bg-surface-100 px-3 py-2 text-mini text-heading placeholder:text-muted focus:border-brand-500 focus:outline-none focus:ring-2 focus:ring-brand-500/30';

function categoryColor(category: string): string {
  let h = 0;
  for (let i = 0; i < category.length; i++) h = (h * 31 + category.charCodeAt(i)) | 0;
  return CATEGORY_COLORS[Math.abs(h) % CATEGORY_COLORS.length] ?? 'border-l-sky-500';
}

function formatDate(value: string | null | undefined): string {
  if (!value) return '—';
  return value.slice(0, 10);
}

function text(value: unknown): string {
  return typeof value === 'string' ? value : value == null ? '' : String(value);
}

/* ------------------------------------------------------------------ shell */

export default function DigitalSelection(): JSX.Element {
  const location = useLocation();
  const navigate = useNavigate();
  const { data, loading, error, refetch } = useDataFetch<Index>({
    url: '/api/v1/digital-selection/',
    ttl: 15 * 60_000,
  });

  const activeTab: Tab = HASH_TO_TAB[location.hash.replace(/^#/, '')] ?? 'tools';
  const selectTab = useCallback(
    (tab: Tab) => {
      navigate({ pathname: location.pathname, search: location.search, hash: `#${tab}` }, { replace: true });
    },
    [navigate, location.pathname, location.search]
  );

  // Catalog filters live at page level so switching tabs keeps the user's
  // search in place (the section sub-tabs below narrow it further).
  const [q, setQ] = useState('');
  const [debouncedQ, setDebouncedQ] = useState('');
  const [category, setCategory] = useState('');
  const [subcategory, setSubcategory] = useState('');
  const [platform, setPlatform] = useState('');
  const [costGroup, setCostGroup] = useState('');
  const [country, setCountry] = useState('');
  const [state, setState] = useState('');
  const [pages, setPages] = useState(1);
  const [section, setSection] = useState('tool');
  const [showAllCategories, setShowAllCategories] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selectedWorkflowId, setSelectedWorkflowId] = useState<string | null>(null);

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedQ(q), 220);
    return () => window.clearTimeout(timer);
  }, [q]);

  const catalogTab = activeTab === 'tools' || activeTab === 'dirs' || activeTab === 'records';

  /** A top tab chooses the default section; tool/gh and records/platform are
   *  narrowed with a sub-tab because the API filters one section at a time. */
  useEffect(() => {
    setSection(activeTab === 'dirs' ? 'dir' : activeTab === 'records' ? 'records' : 'tool');
    setPages(1);
  }, [activeTab]);

  useEffect(() => {
    setPages(1);
  }, [debouncedQ, category, subcategory, platform, costGroup, country, state, section]);

  const query = useMemo(() => {
    const p = new URLSearchParams();
    if (debouncedQ.trim()) p.set('q', debouncedQ.trim());
    if (section) p.set('section', section);
    if (category) p.set('category', category);
    if (subcategory) p.set('subcategory', subcategory);
    if (platform) p.set('platform', platform);
    if (costGroup) p.set('costGroup', costGroup);
    if (country) p.set('country', country);
    if (state) p.set('state', state);
    p.set('limit', String(PAGE_SIZE * pages));
    p.set('offset', '0');
    return p.toString();
  }, [debouncedQ, section, category, subcategory, platform, costGroup, country, state, pages]);

  const entries = useDataFetch<EntriesResponse>({
    url: catalogTab ? `/api/v1/digital-selection/entries?${query}` : null,
    ttl: 5 * 60_000,
  });

  const detail = useDataFetch<FullEntry>({
    url: selectedId ? `/api/v1/digital-selection/entries/${encodeURIComponent(selectedId)}` : null,
    ttl: 15 * 60_000,
  });

  const clearFilters = () => {
    setQ('');
    setCategory('');
    setSubcategory('');
    setPlatform('');
    setCostGroup('');
    setCountry('');
    setState('');
  };

  return (
    <DataPageLayout
      backTo="/threatintel"
      icon={<Compass size={28} />}
      title="Digital Selection"
      description={
        <>
          Every tool and resource, sorted by what you are trying to find. An original in-site replica of the{' '}
          <a
            href={sanitizeUrl(data?.sourceUrl) || 'https://digitalselection.io/'}
            target="_blank"
            rel="noopener noreferrer"
            className="underline decoration-dotted"
          >
            Digital Selection
          </a>{' '}
          catalog — tools, GitHub projects, frameworks, public records and task guides in one place.
        </>
      }
      metaDescription="CC BY 4.0 replica of the Digital Selection catalog: 3,672 OSINT, cybersecurity and threat-intelligence tools, frameworks and public records, sorted by what you are trying to find."
      skipMeta
      loading={loading && !data}
      error={error && !data ? error : null}
      onRetry={refetch}
      maxWidthClass="max-w-7xl"
    >
      <PageMeta
        title="Digital Selection — tools sorted by what you are trying to find"
        description="An in-site replica of the CC BY 4.0 Digital Selection catalog: tools, GitHub resources, frameworks, public records and workflow guides."
        section="Threat Intel"
        canonicalPath="/threatintel/digital-selection"
      />

      {data && (
        <>
          <div className="mb-5 flex flex-wrap items-center gap-x-5 gap-y-2 text-mini text-muted">
            <span>
              <span className="font-mono font-semibold text-fg">{data.counts.entries.toLocaleString()}</span> entries
            </span>
            <span>
              updated <span className="font-mono text-fg">{formatDate(data.generatedAt)}</span>
            </span>
            <span>
              <span className="font-mono font-semibold text-fg">{data.counts.workflows}</span> workflows
            </span>
            <span className="text-micro">
              Catalog content CC BY 4.0 — Digital Selection, curated by {data.curator || 'Dina Sadek'}
            </span>
          </div>

          <div className="mb-6 flex flex-wrap gap-1.5" role="tablist" aria-label="Digital Selection sections">
            {TABS.map((t) => {
              const Icon = t.icon;
              const selected = activeTab === t.id;
              return (
                <button
                  key={t.id}
                  type="button"
                  role="tab"
                  id={`ds-tab-${t.id}`}
                  aria-controls={`ds-panel-${t.id}`}
                  aria-selected={selected}
                  onClick={() => selectTab(t.id)}
                  className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-mini font-medium focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 ${
                    selected
                      ? 'border-brand-500/50 bg-brand-500/10 text-brand-700 dark:text-brand-300'
                      : 'border-line-1 text-muted hover:text-heading hover:border-brand-400'
                  }`}
                >
                  <Icon size={13} /> {t.label}
                </button>
              );
            })}
          </div>

          {catalogTab && (
            <CatalogPanel
              data={data}
              showHero={activeTab === 'tools'}
              section={section}
              onSectionChange={setSection}
              q={q}
              onQChange={setQ}
              category={category}
              onCategoryChange={setCategory}
              subcategory={subcategory}
              onSubcategoryChange={setSubcategory}
              platform={platform}
              onPlatformChange={setPlatform}
              costGroup={costGroup}
              onCostGroupChange={setCostGroup}
              country={country}
              onCountryChange={setCountry}
              state={state}
              onStateChange={setState}
              onClearFilters={clearFilters}
              showAllCategories={showAllCategories}
              onToggleAllCategories={() => setShowAllCategories((v) => !v)}
              entriesData={entries.data}
              entriesLoading={entries.loading}
              entriesError={entries.error}
              pages={pages}
              onShowMore={() => setPages((p) => p + 1)}
              onOpenEntry={setSelectedId}
              onStartPoint={(value) => {
                setQ(value);
                setSection('tool');
                selectTab('tools');
              }}
            />
          )}

          {activeTab === 'tasks' && (
            <WorkflowsPanel
              workflows={data.workflows}
              selectedId={selectedWorkflowId}
              onSelect={setSelectedWorkflowId}
              onOpenEntry={setSelectedId}
            />
          )}

          {activeTab === 'ethics' && <ProsePanel prose={data.ethics} label="Ethics" />}
          {activeTab === 'about' && <ProsePanel prose={data.about} label="About" />}

          <div className="mt-10 flex flex-wrap items-center gap-2 border-t border-line-1 pt-4 text-micro text-muted">
            <ShieldCheck size={12} />
            <span>Catalog content CC BY 4.0 — Digital Selection, curated by Dina Sadek.</span>
            {sanitizeUrl(data.sourceUrl) && (
              <a
                href={sanitizeUrl(data.sourceUrl)}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 text-brand-600 hover:underline dark:text-brand-400"
              >
                View the original catalog <ExternalLink size={10} />
              </a>
            )}
            <span className="ml-auto">{data.license}</span>
          </div>
        </>
      )}

      <Drawer
        open={Boolean(selectedId)}
        onClose={() => setSelectedId(null)}
        title={detail.data?.name ?? 'Loading entry…'}
        size="xl"
      >
        {detail.loading && detail.data?.id !== selectedId && (
          <p className="py-8 text-center text-mini font-mono text-muted">loading entry…</p>
        )}
        {detail.error && detail.data?.id !== selectedId && (
          <p className="py-8 text-center text-mini text-rose-600 dark:text-rose-400">{detail.error}</p>
        )}
        {detail.data?.id === selectedId && <EntryDetail entry={detail.data} />}
      </Drawer>
    </DataPageLayout>
  );
}

/* --------------------------------------------------------------- catalog */

interface CatalogPanelProps {
  data: Index;
  showHero: boolean;
  section: string;
  onSectionChange: (v: string) => void;
  q: string;
  onQChange: (v: string) => void;
  category: string;
  onCategoryChange: (v: string) => void;
  subcategory: string;
  onSubcategoryChange: (v: string) => void;
  platform: string;
  onPlatformChange: (v: string) => void;
  costGroup: string;
  onCostGroupChange: (v: string) => void;
  country: string;
  onCountryChange: (v: string) => void;
  state: string;
  onStateChange: (v: string) => void;
  onClearFilters: () => void;
  showAllCategories: boolean;
  onToggleAllCategories: () => void;
  entriesData: EntriesResponse | null;
  entriesLoading: boolean;
  entriesError: string | null;
  pages: number;
  onShowMore: () => void;
  onOpenEntry: (id: string) => void;
  onStartPoint: (q: string) => void;
}

function CatalogPanel(p: CatalogPanelProps): JSX.Element {
  const { data, section } = p;
  const subs = p.subcategory
    ? []
    : data.facets.subcategories.filter((f) => !p.category || f.name.toLowerCase().includes(p.category.toLowerCase()));
  const subOptions = subs.length > 0 ? subs : data.facets.subcategories;
  const categories = p.showAllCategories ? data.facets.categories : data.facets.categories.slice(0, 24);
  const sectionOptions =
    section === 'tool' || section === 'gh'
      ? [
          { value: 'tool', label: 'Tools', count: data.counts.bySection?.tool ?? 0 },
          { value: 'gh', label: 'GitHub resources', count: data.counts.bySection?.gh ?? 0 },
        ]
      : section === 'records' || section === 'platform'
        ? [
            { value: 'records', label: 'Public records', count: data.counts.bySection?.records ?? 0 },
            { value: 'platform', label: 'Platforms', count: data.counts.bySection?.platform ?? 0 },
          ]
        : [{ value: 'dir', label: 'Frameworks & toolkits', count: data.counts.bySection?.dir ?? 0 }];

  const rows = p.entriesData?.entries ?? [];
  const total = p.entriesData?.total ?? p.entriesData?.count ?? 0;
  const hasMore = rows.length > 0 && rows.length < total;

  return (
    <section
      id={`ds-panel-${section === 'dir' ? 'dirs' : section === 'records' || section === 'platform' ? 'records' : 'tools'}`}
      role="tabpanel"
    >
      {p.showHero && <Hero counts={data.counts} onStartPoint={p.onStartPoint} />}

      <div className="mb-5">
        <div className="mb-2 flex items-baseline justify-between gap-3">
          <h2 className="text-base font-semibold text-heading">Browse the catalog</h2>
          <span className="font-mono text-micro text-muted">pick a category to filter the list</span>
        </div>
        <div className="flex flex-wrap gap-2">
          {categories.map((c) => {
            const active = p.category === c.name;
            return (
              <button
                key={c.name}
                type="button"
                aria-pressed={active}
                onClick={() => {
                  p.onCategoryChange(active ? '' : c.name);
                  p.onSubcategoryChange('');
                }}
                className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-mini transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 ${
                  active
                    ? 'border-brand-500/60 bg-brand-500/10 text-brand-700 dark:text-brand-300'
                    : 'border-line-1 bg-surface-100 text-body hover:border-brand-400 hover:text-heading'
                }`}
              >
                <span className={`h-3.5 w-1 rounded-full ${categoryColor(c.name).replace('border-l-', 'bg-')}`} />
                <span className="truncate">{c.name}</span>
                <span className="font-mono text-micro text-muted">{c.count}</span>
              </button>
            );
          })}
        </div>
        {data.facets.categories.length > 24 && (
          <button
            type="button"
            onClick={p.onToggleAllCategories}
            className="mt-2 inline-flex items-center gap-1 text-micro text-brand-600 hover:underline dark:text-brand-400"
          >
            {p.showAllCategories ? 'Show fewer categories' : `Show all ${data.facets.categories.length} categories`}
            <ChevronDown size={11} className={p.showAllCategories ? 'rotate-180' : ''} />
          </button>
        )}
      </div>

      <div className="sticky top-0 z-20 mb-4 space-y-2 rounded-2xl border border-line-1 bg-surface-100/95 p-3 backdrop-blur">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-[220px] flex-1">
            <Search size={14} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-muted" />
            <input
              value={p.q}
              onChange={(e) => p.onQChange(e.target.value)}
              placeholder="Search by name, category, subcategory or URL…"
              aria-label="Search the catalog"
              className={`${inputCls} pl-9`}
            />
          </div>
          <select
            value={p.category}
            onChange={(e) => {
              p.onCategoryChange(e.target.value);
              p.onSubcategoryChange('');
            }}
            aria-label="Category"
            className={`${inputCls} w-auto min-w-[140px]`}
          >
            <option value="">All categories</option>
            {data.facets.categories.map((f) => (
              <option key={f.name} value={f.name}>
                {f.name} ({f.count})
              </option>
            ))}
          </select>
          <select
            value={p.subcategory}
            onChange={(e) => p.onSubcategoryChange(e.target.value)}
            aria-label="Subcategory"
            className={`${inputCls} w-auto min-w-[140px]`}
          >
            <option value="">All subcategories</option>
            {subOptions.map((f) => (
              <option key={f.name} value={f.name}>
                {f.name} ({f.count})
              </option>
            ))}
          </select>
          <select
            value={p.platform}
            onChange={(e) => p.onPlatformChange(e.target.value)}
            aria-label="Platform"
            className={`${inputCls} w-auto min-w-[130px]`}
          >
            <option value="">All platforms</option>
            {data.facets.platforms.map((f) => (
              <option key={f.name} value={f.name}>
                {f.name} ({f.count})
              </option>
            ))}
          </select>
          <select
            value={p.country}
            onChange={(e) => p.onCountryChange(e.target.value)}
            aria-label="Country"
            className={`${inputCls} w-auto min-w-[120px]`}
          >
            <option value="">All countries</option>
            {data.facets.countries.map((f) => (
              <option key={f.name} value={f.name}>
                {f.name} ({f.count})
              </option>
            ))}
          </select>
          <select
            value={p.state}
            onChange={(e) => p.onStateChange(e.target.value)}
            aria-label="US state"
            className={`${inputCls} w-auto min-w-[110px]`}
          >
            <option value="">All US states</option>
            {data.facets.states.map((f) => (
              <option key={f.name} value={f.name}>
                {f.name} ({f.count})
              </option>
            ))}
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="flex flex-wrap items-center gap-1.5" aria-label="Section">
            {sectionOptions.map((s) => (
              <button
                key={s.value}
                type="button"
                aria-pressed={section === s.value}
                onClick={() => p.onSectionChange(s.value)}
                className={`rounded-full border px-2.5 py-1 text-micro font-mono focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 ${
                  section === s.value
                    ? 'border-brand-500/60 bg-brand-500/10 text-brand-700 dark:text-brand-300'
                    : 'border-line-1 text-muted hover:text-heading'
                }`}
              >
                {s.label} <span className="opacity-70">{s.count.toLocaleString()}</span>
              </button>
            ))}
          </div>
          <div className="flex flex-wrap items-center gap-1.5" aria-label="Cost">
            <Filter size={12} className="text-muted" />
            {COST_CHIPS.map((c) => (
              <button
                key={c.value}
                type="button"
                aria-pressed={p.costGroup === c.value}
                onClick={() => p.onCostGroupChange(p.costGroup === c.value ? '' : c.value)}
                className={`rounded-full border px-2.5 py-1 text-micro focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 ${
                  p.costGroup === c.value
                    ? 'border-brand-500/60 bg-brand-500/10 text-brand-700 dark:text-brand-300'
                    : 'border-line-1 text-muted hover:text-heading'
                }`}
              >
                {c.label}
              </button>
            ))}
          </div>
          <button
            type="button"
            onClick={p.onClearFilters}
            className="ml-auto inline-flex items-center gap-1 rounded-lg border border-line-1 px-2.5 py-1 text-micro text-muted hover:text-heading focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500"
          >
            <X size={11} /> Clear all filters
          </button>
          <span className="font-mono text-micro text-muted">
            <span className="font-semibold text-fg">{rows.length.toLocaleString()}</span> of {total.toLocaleString()}{' '}
            shown · {data.counts.entries.toLocaleString()} in the catalog
          </span>
        </div>
      </div>

      {p.entriesLoading && rows.length === 0 && (
        <p className="py-10 text-center text-mini font-mono text-muted">loading entries…</p>
      )}
      {p.entriesError && rows.length === 0 && (
        <p className="py-10 text-center text-mini text-rose-600 dark:text-rose-400">{p.entriesError}</p>
      )}
      {!p.entriesLoading && rows.length === 0 && (
        <p className="surface-card p-8 text-center text-mini text-muted">No entries match these filters.</p>
      )}

      {rows.length > 0 && (
        <div className="mb-4">
          <AiSummaryCard
            surface="Digital Selection"
            dayKey={data.generatedAt?.slice(0, 10)}
            requireAdmin={false}
            autoFetch={false}
            items={rows.slice(0, 20).map((entry) => ({
              title: entry.name,
              body: [entry.category, entry.subcategory].filter(Boolean).join(' / '),
              source: 'Digital Selection',
            }))}
          />
        </div>
      )}

      {rows.length > 0 && (
        <ul className="space-y-1.5">
          {rows.map((entry) => {
            const Icon = SECTION_ICON[entry.section] ?? Globe2;
            return (
              <li key={entry.id} className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => p.onOpenEntry(entry.id)}
                  aria-label={`Open details for ${entry.name}`}
                  className={`flex min-w-0 flex-1 items-center gap-3 rounded-r-lg border border-line-1 border-l-4 bg-surface-100 px-3 py-2 text-left transition-colors hover:border-brand-400 hover:bg-surface-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 ${categoryColor(entry.category || entry.section)}`}
                >
                  <span className="grid h-8 w-8 shrink-0 place-items-center rounded-lg border border-line-1 bg-surface-200 text-brand-600 dark:text-brand-400">
                    <Icon size={14} />
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-sm font-medium text-heading">{entry.name}</span>
                    <span className="block truncate text-micro text-muted">
                      {entry.category || SECTION_LABEL[entry.section] || entry.section}
                      {entry.subcategory ? ` · ${entry.subcategory}` : ''}
                      {entry.country ? ` · ${entry.country}${entry.state ? `, ${entry.state}` : ''}` : ''}
                    </span>
                  </span>
                  <span className="hidden shrink-0 font-mono text-micro text-muted sm:block">
                    {SECTION_LABEL[entry.section] ?? entry.section}
                  </span>
                  <span
                    className={`shrink-0 rounded-full border px-2 py-0.5 text-micro ${COST_STYLE[entry.costGroup] ?? COST_STYLE.unv}`}
                  >
                    {entry.cost || entry.costGroup}
                  </span>
                  <ArrowRight size={13} className="shrink-0 text-muted" />
                </button>
                <PostAnalysisButton
                  compact
                  title={entry.name}
                  description={[entry.category, entry.subcategory].filter(Boolean).join(' / ')}
                  source="Digital Selection"
                />
              </li>
            );
          })}
        </ul>
      )}

      {hasMore && (
        <div className="mt-5 flex justify-center">
          <button
            type="button"
            onClick={p.onShowMore}
            className="inline-flex items-center gap-2 rounded-xl border border-line-1 px-4 py-2 text-mini text-body hover:border-brand-400 hover:text-heading focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500"
          >
            Show more <ChevronDown size={13} />
          </button>
        </div>
      )}
    </section>
  );
}

function Hero({ counts, onStartPoint }: { counts: Index['counts']; onStartPoint: (q: string) => void }): JSX.Element {
  const kpis = [
    { label: 'Catalog entries', value: counts.entries },
    { label: 'Tools & GitHub', value: counts.tools },
    { label: 'Frameworks & toolkits', value: counts.frameworks },
    { label: 'Public records', value: counts.records },
  ];
  return (
    <div className="surface-card mb-7 overflow-hidden p-5 sm:p-7">
      <p className="mb-2 font-mono text-micro tracking-[0.18em] text-brand-600 dark:text-brand-400">
        OSINT · CYBERSECURITY · THREAT INTELLIGENCE
      </p>
      <h2 className="max-w-3xl font-display text-2xl font-semibold leading-tight tracking-tight text-heading sm:text-3xl">
        Every tool and resource, sorted by what you are trying to find.
      </h2>
      <div className="mt-5 grid grid-cols-2 gap-2 sm:grid-cols-4">
        {kpis.map((k) => (
          <div key={k.label} className="rounded-xl border border-line-1 bg-surface-100 p-3">
            <div className="font-display text-xl font-semibold text-heading">{k.value.toLocaleString()}</div>
            <div className="text-micro text-muted">{k.label}</div>
          </div>
        ))}
      </div>
      <div className="mt-5 border-t border-line-1 pt-4">
        <p className="mb-2 flex items-center gap-1.5 text-mini font-medium text-heading">
          <ListFilter size={13} className="text-brand-500" /> Start with what you have
        </p>
        <div className="flex flex-wrap gap-1.5">
          {START_POINTS.map((s) => (
            <button
              key={s.label}
              type="button"
              onClick={() => onStartPoint(s.q)}
              className="inline-flex items-center gap-1 rounded-full border border-line-1 bg-surface-100 px-2.5 py-1 text-micro text-body hover:border-brand-400 hover:text-heading focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500"
            >
              {s.label} <ArrowUpRight size={10} className="text-muted" />
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------- detail drawer */

function EntryDetail({ entry }: { entry: FullEntry }): JSX.Element {
  const href = sanitizeUrl(entry.url);
  const external = href ? (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      className="inline-flex items-center gap-1.5 rounded-xl bg-brand-600 px-3 py-2 text-mini font-medium text-on-fill hover:bg-brand-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500"
    >
      Open tool <ExternalLink size={12} />
    </a>
  ) : null;

  return (
    <div className="space-y-5 pb-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className="rounded-full border border-line-1 px-2 py-0.5 font-mono text-micro text-muted">
              {SECTION_LABEL[entry.section] ?? entry.section}
            </span>
            <span
              className={`rounded-full border px-2 py-0.5 text-micro ${COST_STYLE[entry.costGroup] ?? COST_STYLE.unv}`}
            >
              {entry.cost || entry.costGroup}
            </span>
          </div>
          <p className="mt-2 text-mini text-muted">
            {entry.category}
            {entry.subcategory ? ` · ${entry.subcategory}` : ''}
          </p>
        </div>
        {external}
      </div>

      {entry.whatItDoes && <p className="text-sm leading-relaxed text-body">{entry.whatItDoes}</p>}

      <Field label="Also listed in">
        {entry.also.length > 0 ? (
          <div className="flex flex-wrap gap-1.5">
            {entry.also.map((a, i) => {
              const label = typeof a === 'string' ? a : text(a?.name ?? a?.label ?? a?.url);
              const url = typeof a === 'string' ? '' : text(a?.url);
              const safe = sanitizeUrl(url);
              return safe ? (
                <a
                  key={`${label}-${i}`}
                  href={safe}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="rounded-full border border-line-1 px-2 py-0.5 text-micro text-brand-600 hover:underline dark:text-brand-400"
                >
                  {label} <ExternalLink size={9} className="inline" />
                </a>
              ) : (
                <span
                  key={`${label}-${i}`}
                  className="rounded-full border border-line-1 px-2 py-0.5 text-micro text-muted"
                >
                  {label}
                </span>
              );
            })}
          </div>
        ) : (
          <span className="text-mini text-muted">—</span>
        )}
      </Field>

      <div className="grid gap-x-6 gap-y-3 sm:grid-cols-2">
        <Field label="Categories">{entry.categories.join(', ') || '—'}</Field>
        <Field label="Subcategories">{entry.subcategories.join(', ') || '—'}</Field>
        <Field label="Cost detail">{entry.costDetail || '—'}</Field>
        <Field label="Account required">{entry.accountRequired || '—'}</Field>
        <Field label="Platforms">{entry.platforms.join(', ') || '—'}</Field>
        <Field label="Platform flags">{entry.platformFlags.join(', ') || '—'}</Field>
        <Field label="Multi-platform">{entry.multiPlatform ? 'Yes' : '—'}</Field>
        <Field label="License">{entry.license || '—'}</Field>
        <Field label="Citing">{entry.citing || '—'}</Field>
        <Field label="Usage">{entry.usage || '—'}</Field>
        <Field label="Last checked">{entry.lastChecked || '—'}</Field>
        <Field label="Active since">{entry.activeSince || '—'}</Field>
        <Field label="Owner">{entry.owner || '—'}</Field>
        <Field label="City">{entry.city || '—'}</Field>
        <Field label="State">{entry.state || '—'}</Field>
        <Field label="Country">{entry.country || '—'}</Field>
        <Field label="Country of origin">{entry.countryOfOrigin || '—'}</Field>
        <Field label="Location">{entry.location || '—'}</Field>
        <Field label="Region">{entry.region || '—'}</Field>
        <Field label="Languages">{entry.languages.join(', ') || '—'}</Field>
        <Field label="Files">{filesLabel(entry.files)}</Field>
      </div>

      {entry.notes && (
        <div className="rounded-xl border border-line-1 bg-surface-100 p-3">
          <p className="mb-1 font-mono text-micro uppercase tracking-wide text-muted">Notes</p>
          <p className="text-mini leading-relaxed text-body">{entry.notes}</p>
        </div>
      )}
    </div>
  );
}

function filesLabel(files: unknown): string {
  if (files == null || files === '') return '—';
  if (Array.isArray(files))
    return (
      files
        .map((f) =>
          text(
            typeof f === 'object' && f ? ((f as Record<string, unknown>).name ?? (f as Record<string, unknown>).url) : f
          )
        )
        .join(', ') || '—'
    );
  if (typeof files === 'object') {
    const rec = files as Record<string, unknown>;
    return text(rec.name ?? rec.url ?? rec.count ?? JSON.stringify(rec));
  }
  return text(files);
}

function Field({ label, children }: { label: string; children: React.ReactNode }): JSX.Element {
  return (
    <div className="min-w-0 border-b border-line-1 pb-2">
      <dt className="font-mono text-micro uppercase tracking-wide text-muted">{label}</dt>
      <dd className="mt-0.5 break-words text-mini text-body">{children}</dd>
    </div>
  );
}

/* -------------------------------------------------------------- workflows */

function WorkflowsPanel({
  workflows,
  selectedId,
  onSelect,
  onOpenEntry,
}: {
  workflows: WorkflowMeta[];
  selectedId: string | null;
  onSelect: (id: string) => void;
  onOpenEntry: (id: string) => void;
}): JSX.Element {
  const activeId = selectedId && workflows.some((w) => w.id === selectedId) ? selectedId : (workflows[0]?.id ?? null);
  return (
    <section id="ds-panel-tasks" role="tabpanel" aria-labelledby="ds-tab-tasks">
      <div className="mb-4 rounded-xl border border-line-1 bg-surface-100 p-3 text-mini text-muted">
        <Sparkles size={13} className="mr-1 inline text-brand-500" />
        What to Use for What maps a starting point to catalog entries by name and subcategory. Nothing is ranked —
        matches are plain catalog-order hits, not a recommendation or a score.
      </div>
      <div className="grid gap-5 lg:grid-cols-[300px_minmax(0,1fr)]">
        <div>
          <p className="mb-2 font-mono text-micro uppercase tracking-wide text-muted">{workflows.length} workflows</p>
          <div
            className="max-h-[70vh] space-y-1 overflow-y-auto pr-1"
            role="tablist"
            aria-orientation="vertical"
            aria-label="Workflows"
          >
            {workflows.map((w) => (
              <button
                key={w.id}
                type="button"
                role="tab"
                aria-selected={activeId === w.id}
                aria-controls="ds-workflow-detail"
                onClick={() => onSelect(w.id)}
                className={`block w-full rounded-xl border px-3 py-2 text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 ${
                  activeId === w.id
                    ? 'border-brand-500/60 bg-brand-500/10 text-heading'
                    : 'border-line-1 bg-surface-100 text-body hover:border-brand-400'
                }`}
              >
                <span className="block text-mini font-medium">{w.name}</span>
                <span className="font-mono text-micro text-muted">
                  {w.resourceCount} resources · {w.steps.length} steps
                </span>
              </button>
            ))}
          </div>
        </div>
        {activeId && <WorkflowDetailPanel id={activeId} onOpenEntry={onOpenEntry} />}
      </div>
    </section>
  );
}

function WorkflowDetailPanel({ id, onOpenEntry }: { id: string; onOpenEntry: (entryId: string) => void }): JSX.Element {
  const { data, loading, error } = useDataFetch<WorkflowDetail>({
    url: `/api/v1/digital-selection/workflows/${encodeURIComponent(id)}`,
    ttl: 15 * 60_000,
  });
  const cache = useRef<Map<string, ResolvedEntry | null>>(new Map());

  return (
    <div id="ds-workflow-detail" role="tabpanel" className="min-w-0 space-y-4">
      {loading && !data && <p className="py-10 text-center text-mini font-mono text-muted">loading workflow…</p>}
      {error && !data && <p className="py-10 text-center text-mini text-rose-600 dark:text-rose-400">{error}</p>}
      {data && (
        <>
          <div className="surface-card p-4">
            <h3 className="text-lg font-semibold text-heading">{data.name}</h3>
            <dl className="mt-3 grid gap-x-6 gap-y-2 sm:grid-cols-2">
              <Field label="Audience">{data.audience || '—'}</Field>
              <Field label="Guardrail">{data.guardrail || '—'}</Field>
            </dl>
            <p className="mt-3 text-micro text-muted">
              {data.resourceCount} resources · {data.steps.length} steps · unranked, in catalog order
            </p>
          </div>
          <ol className="space-y-2">
            {data.steps.map((step, i) => (
              <StepRow key={`${step.label}-${i}`} step={step} cache={cache} index={i} onOpenEntry={onOpenEntry} />
            ))}
          </ol>
        </>
      )}
    </div>
  );
}

function StepRow({
  step,
  cache,
  index,
  onOpenEntry,
}: {
  step: WorkflowStepDetail;
  cache: MutableRefObject<Map<string, ResolvedEntry | null>>;
  index: number;
  onOpenEntry: (id: string) => void;
}): JSX.Element {
  const [open, setOpen] = useState(false);
  const [resolved, setResolved] = useState<ResolvedEntry[]>([]);
  const [loading, setLoading] = useState(false);
  const ids = step.matches.slice(0, MAX_STEP_CHIPS);

  useEffect(() => {
    if (!open) return;
    let active = true;
    const missing = ids.filter((id) => !cache.current.has(id));
    if (missing.length === 0) {
      setResolved(ids.map((id) => cache.current.get(id)).filter((v): v is ResolvedEntry => Boolean(v)));
      return;
    }
    setLoading(true);
    void Promise.allSettled(
      missing.map((id) => api.get<FullEntry>(`/api/v1/digital-selection/entries/${encodeURIComponent(id)}`))
    ).then((results) => {
      if (!active) return;
      results.forEach((r, i) => {
        const id = missing[i];
        if (!id) return;
        cache.current.set(id, r.status === 'fulfilled' ? { id, name: r.value.name, url: r.value.url } : null);
      });
      setResolved(ids.map((id) => cache.current.get(id)).filter((v): v is ResolvedEntry => Boolean(v)));
      setLoading(false);
    });
    return () => {
      active = false;
    };
    // `ids` is derived from the step's matches; re-run only when the step opens
    // or the step identity changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, step]);

  return (
    <li className="surface-card p-3">
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center gap-2 text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500"
      >
        <span className="grid h-6 w-6 shrink-0 place-items-center rounded-full bg-brand-500/10 font-mono text-micro text-brand-700 dark:text-brand-300">
          {index + 1}
        </span>
        <span className="min-w-0 flex-1 text-mini font-medium text-heading">{step.label}</span>
        <span className="font-mono text-micro text-muted">
          {step.matches.length} match{step.matches.length === 1 ? '' : 'es'}
        </span>
        <ChevronDown size={13} className={`text-muted transition-transform ${open ? 'rotate-180' : ''}`} />
      </button>
      {step.categories.length > 0 && (
        <p className="mt-1 pl-8 text-micro text-muted">categories: {step.categories.join(', ')}</p>
      )}
      {open && (
        <div className="mt-3 pl-8">
          {loading && <p className="text-micro font-mono text-muted">resolving matches…</p>}
          {!loading && (
            <>
              <div className="flex flex-wrap gap-1.5">
                {resolved.map((e) => (
                  <button
                    key={e.id}
                    type="button"
                    onClick={() => onOpenEntry(e.id)}
                    className="inline-flex items-center gap-1 rounded-full border border-line-1 px-2 py-0.5 text-micro text-body hover:border-brand-400 hover:text-heading focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500"
                  >
                    {e.name} <ArrowUpRight size={9} className="text-muted" />
                  </button>
                ))}
              </div>
              {step.matches.length > MAX_STEP_CHIPS && (
                <p className="mt-2 text-micro text-muted">
                  Showing {MAX_STEP_CHIPS} of {step.matches.length} matches — no ranking, catalog order only.
                </p>
              )}
              {resolved.length === 0 && <p className="text-micro text-muted">No matching entries in the mirror.</p>}
            </>
          )}
        </div>
      )}
    </li>
  );
}

/* -------------------------------------------------------------- prose tabs */

function ProsePanel({ prose, label }: { prose: Prose; label: string }): JSX.Element {
  const id = label === 'Ethics' ? 'ethics' : 'about';
  return (
    <section id={`ds-panel-${id}`} role="tabpanel" aria-labelledby={`ds-tab-${id}`} className="surface-card p-5 sm:p-7">
      <h2 className="font-display text-xl font-semibold text-heading">{prose.title || label}</h2>
      {prose.intro && <p className="mt-2 max-w-3xl text-sm leading-relaxed text-body">{prose.intro}</p>}
      <div className="mt-6 space-y-7">
        {prose.blocks.map((block, i) => (
          <div key={`${block.heading}-${i}`} className="border-t border-line-1 pt-5">
            <h3 className="text-base font-semibold text-heading">{block.heading}</h3>
            {block.paragraphs.map((para, j) => (
              <p key={j} className="mt-2 max-w-3xl text-mini leading-relaxed text-body">
                {para}
              </p>
            ))}
            {block.bullets.length > 0 && (
              <ul className="mt-2 list-disc space-y-1 pl-5 text-mini text-body">
                {block.bullets.map((bullet, j) => (
                  <li key={j}>{bullet}</li>
                ))}
              </ul>
            )}
            {block.rows.length > 0 && (
              <div className="mt-3 overflow-x-auto">
                <table className="w-full min-w-[420px] border-collapse text-mini">
                  <tbody>
                    {block.rows.map((row, j) => (
                      <tr key={j} className="border-b border-line-1 last:border-0">
                        <th className="w-1/3 py-2 pr-3 text-left font-mono font-medium text-heading">
                          {sanitizeUrl(row.url) ? (
                            <a
                              href={sanitizeUrl(row.url)}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="text-brand-600 hover:underline dark:text-brand-400"
                            >
                              {row.term} <ExternalLink size={9} className="inline" />
                            </a>
                          ) : (
                            row.term
                          )}
                        </th>
                        <td className="py-2 text-body">{row.text}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {block.legend.length > 0 && (
              <div className="mt-3 flex flex-wrap gap-x-4 gap-y-1.5">
                {block.legend.map((l, j) => (
                  <span key={j} className="inline-flex items-baseline gap-1.5 text-micro text-muted">
                    <span className="rounded border border-line-1 px-1.5 py-0.5 font-mono text-fg">{l.term}</span>
                    {l.text}
                  </span>
                ))}
              </div>
            )}
          </div>
        ))}
      </div>
      <p className="mt-8 border-t border-line-1 pt-4 text-micro text-muted">
        Mirrored prose — catalog content CC BY 4.0, Digital Selection, curated by Dina Sadek.
      </p>
    </section>
  );
}
