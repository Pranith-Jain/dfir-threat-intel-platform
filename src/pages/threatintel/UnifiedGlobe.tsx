import { Suspense, type JSX } from 'react';
import { PageMeta } from '../../components/PageMeta';
import UnifiedGlobeView from './UnifiedGlobeView';

/**
 * PANOPTICON Globe — the single consolidated surface.
 *
 * Global Pulse, Global Hack Map and CyberView are no longer separate pages or
 * tabs. Their active mirrors feed one globe, one signal rail and one detail
 * popup at /threatintel/globe. Legacy URLs redirect here.
 */
export default function UnifiedGlobe(): JSX.Element {
  return (
    <div className="h-dvh w-full overflow-hidden bg-surface-100 dark:bg-[#070b13]">
      <PageMeta
        title="PANOPTICON Globe — unified threat situation room"
        description="One globe for live Pulse events, Global Hack Map breaches and patch data, and the freshly mirrored CyberView incident map."
        section="Threat Intel"
        canonicalPath="/threatintel/globe"
      />
      <Suspense
        fallback={<div className="flex h-full items-center justify-center text-sm text-muted">Loading globe…</div>}
      >
        <UnifiedGlobeView />
      </Suspense>
    </div>
  );
}
