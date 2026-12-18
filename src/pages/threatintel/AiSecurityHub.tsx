/**
 * AI Security Hub landing.
 *
 * Uses the shared index-only HubIndex so every AI security tool keeps its one
 * canonical direct URL (also listed in the sidebar/catalog) instead of being
 * embedded a second time as a tab inside this hub. Legacy `?view=<tabId>`
 * links redirect to the matching page.
 */
import type { JSX } from 'react';
import { HubIndex } from '../../components/threatintel/HubIndex';

export default function AiSecurityHub(): JSX.Element {
  return <HubIndex hubId="ai-security" titleSuffix=" Hub" />;
}
