/**
 * Index page for the external hub. Pages are registered with direct URLs in
 * src/data/threatintel-hubs.ts; the landing page links to those pages instead
 * of re-embedding them as tabs.
 */
import { HubIndex } from '../../components/threatintel/HubIndex';

export default function ExternalHub(): JSX.Element {
  return <HubIndex hubId="external" />;
}
