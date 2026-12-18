/**
 * DFIR category hub landing.
 *
 * Thin wrapper over the shared HubIndex: the registry in
 * `src/data/dfir-hubs.ts` already gives every tool one direct, bookmarkable
 * URL, so the hub is an index of links (no second embedded copy). The hub is
 * resolved from the current pathname; legacy `?tab=` / `?view=` links
 * redirect to the matching direct tool URL.
 */
import type { JSX } from 'react';
import { HubIndex } from '../../components/threatintel/HubIndex';
import { HUB_META } from '../../data/dfir-hubs';

export default function DfirCategoryHub(): JSX.Element {
  return (
    <HubIndex
      registry={HUB_META}
      basePath="/dfir"
      backLabel="DFIR"
      registryFile="src/data/dfir-hubs.ts"
      titleSuffix=" Hub"
    />
  );
}
