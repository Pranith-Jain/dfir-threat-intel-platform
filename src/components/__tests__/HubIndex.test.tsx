/**
 * HubIndex legacy-link behaviour. Hub landings are now indexes of direct
 * URLs; an old /hub?view=<tabId> bookmark must still land on the real page.
 */
import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter, Routes, Route, useLocation } from 'react-router-dom';
import { HubIndex } from '../threatintel/HubIndex';

function Probe() {
  const location = useLocation();
  return <span data-testid="at">{location.pathname}</span>;
}

function renderAt(entry: string) {
  render(
    <MemoryRouter initialEntries={[entry]}>
      <Routes>
        <Route path="/threatintel/feeds/hub" element={<HubIndex hubId="feeds" />} />
        <Route path="/threatintel/feeds/offseq" element={<Probe />} />
        <Route path="*" element={<Probe />} />
      </Routes>
    </MemoryRouter>
  );
}

describe('HubIndex', () => {
  it('renders the registry pages as direct links', () => {
    renderAt('/threatintel/feeds/hub');
    expect(screen.getByText('OffSeq Threat Radar')).toBeTruthy();
    expect(screen.getByText('Feeds & Sources')).toBeTruthy();
  });

  it('redirects a legacy ?view= tab link to its direct page', () => {
    renderAt('/threatintel/feeds/hub?view=offseq');
    expect(screen.getByTestId('at').textContent).toBe('/threatintel/feeds/offseq');
  });

  it('does not list the hub landing itself as a page card', () => {
    renderAt('/threatintel/feeds/hub');
    expect(screen.queryByText('Intel Feeds Hub')).toBeNull();
  });
});
