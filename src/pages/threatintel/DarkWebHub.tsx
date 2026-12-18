/**
 * Index page for the darkweb hub. Pages are registered with direct URLs in
 * src/data/threatintel-hubs.ts; the landing page links to those pages instead
 * of re-embedding them as tabs.
 */
import { HubIndex } from '../../components/threatintel/HubIndex';

export default function DarkWebHub(): JSX.Element {
  return <HubIndex hubId="darkweb" />;
}
