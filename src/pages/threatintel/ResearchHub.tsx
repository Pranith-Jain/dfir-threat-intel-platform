/**
 * Index page for the research-hub hub. Pages are registered with direct URLs in
 * src/data/threatintel-hubs.ts; the landing page links to those pages instead
 * of re-embedding them as tabs.
 */
import { HubIndex } from '../../components/threatintel/HubIndex';

export default function ResearchHub(): JSX.Element {
  return <HubIndex hubId="research-hub" />;
}
