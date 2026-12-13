import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, useLocation } from 'react-router-dom';
import ReconSources from '../ReconSources';
import { memoryCache } from '../../../infrastructure/cache/memory-cache';

/** The page must give every manifest source its own tab (not five merged
 *  category tabs), and the selected tab must survive refresh/share via ?tab=. */
const IDS = [
  'awesome-asset-discovery',
  'artexpot',
  'ai-honeypot',
  'offensive-agency',
  'offensive-ai-intel',
  'artex-sh',
  'scanmalware',
  'maxintel',
  'osint-link',
  'vulnlookup-ndaal',
  'aitmpl',
  'hackllm',
];

const SOURCES = IDS.map((id) => ({
  id,
  name: id,
  url: `https://example.com/${id}`,
  kind: 'site',
  license: 'none stated',
  access: 'deep-link',
  summary: `Summary for ${id}`,
  tags: ['test'],
}));

function stubFetch() {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: unknown) => {
      const url = String(input);
      let body: unknown;
      if (url.endsWith('/recon-sources/')) {
        body = { generatedAt: '2026-12-13T00:00:00.000Z', counts: { sources: IDS.length }, sources: SOURCES };
      } else if (url.includes('/recon-sources/sources/')) {
        const id = decodeURIComponent(url.split('/sources/')[1] ?? '');
        const source = SOURCES.find((s) => s.id === id) ?? SOURCES[0];
        const named = [{ name: `entry-${id}`, url: `https://example.com/${id}/e`, category: 'cat', description: 'd' }];
        body = {
          source,
          assetDiscovery: { categories: ['cat'], entries: named },
          osintLink: { categories: ['cat'], entries: named },
          maxintel: { categories: ['cat'], tools: named },
          aitmpl: { components: named },
          artexPot: { repoUrl: source.url, license: 'x', note: 'n', honeypots: [] },
          aiHoneypot: { feedUrl: source.url, homeUrl: source.url, note: 'n', detections: [] },
          offensiveAgency: { apiBase: '', docsUrl: source.url, attribution: 'attr', endpoints: [] },
          offensiveAiIntel: { sections: [], articles: [] },
          artexSh: { asOf: '2026-12-13', stats: [], links: [] },
          scanmalware: { apiBase: '', docsUrl: source.url, version: '1.0', endpoints: [], features: [] },
          vulnlookup: { baseUrl: source.url, openapiUrl: `${source.url}/openapi`, note: 'n', dashboards: ['nvd'] },
          hackllm: { note: 'n', pages: [] },
        };
      } else if (url.includes('offensive-agency/status')) {
        body = { data: { hosts_active: 0, agents: 0, ref_day: '2026-12-13' } };
      } else if (url.includes('offensive-agency/hosts')) {
        body = { data: [] };
      } else if (url.includes('scanmalware/recent')) {
        body = { results: [] };
      } else {
        body = {};
      }
      return new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } });
    })
  );
}

function LocationProbe(): JSX.Element {
  const location = useLocation();
  return <span data-testid="location">{location.search}</span>;
}

function renderPage(initial: string) {
  return render(
    <MemoryRouter initialEntries={[initial]}>
      <ReconSources />
      <LocationProbe />
    </MemoryRouter>
  );
}

beforeEach(() => {
  memoryCache.clear();
  stubFetch();
});
afterEach(() => vi.unstubAllGlobals());

describe('ReconSources — one tab per source', () => {
  it('renders a tab for each of the twelve sources and selects the deep-linked one', async () => {
    renderPage('/threatintel/recon-sources?tab=scanmalware');

    const tabs = await screen.findAllByRole('tab');
    expect(tabs).toHaveLength(12);
    expect(screen.getByRole('tab', { name: /ScanMalware/i })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByRole('tab', { name: /Asset Discovery/i })).toHaveAttribute('aria-selected', 'false');

    const panel = screen.getByRole('tabpanel');
    expect(within(panel).getByText('Summary for scanmalware')).toBeInTheDocument();
    await waitFor(() => expect(within(panel).getByText(/Live API v1\.0/)).toBeInTheDocument());
  });

  it('defaults to the first source and writes the selected source id back to the URL', async () => {
    const user = userEvent.setup();
    renderPage('/threatintel/recon-sources');

    await waitFor(() => expect(screen.getAllByRole('tab')).toHaveLength(12));
    expect(screen.getByRole('tab', { name: /Asset Discovery/i })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByTestId('location')).toHaveTextContent('');

    await user.click(screen.getByRole('tab', { name: /OSINT\.link/i }));
    await waitFor(() => expect(screen.getByTestId('location')).toHaveTextContent('?tab=osint-link'));
    expect(screen.getByRole('tab', { name: /OSINT\.link/i })).toHaveAttribute('aria-selected', 'true');
  });
});
