/**
 * Vera — multi-mode chat prompts for the conversational CTI front-end.
 *
 * Exvora.ai positions Vera as "your analyst on call" with four modes:
 *   - Ask         — quick, sourced, conversational answers
 *   - Investigate  — multi-step reasoning with tool calls (full agent mesh)
 *   - Draft       — produces a report (TLP-marked, board-ready)
 *   - Challenge   — adversarial: stress-tests the user's read of a threat
 *
 * Each mode has its own system prompt + a mode-specific step-budget / toolset.
 * The mode is a user-facing affordance; the engine routes accordingly.
 */

export type VeraMode = 'ask' | 'investigate' | 'draft' | 'challenge';

export interface VeraModeConfig {
  id: VeraMode;
  label: string;
  description: string;
  /** Max agent steps before forcing synthesis. */
  maxSteps: number;
  /** Subset of tool names this mode is allowed to call (empty = full set). */
  allowedTools: string[] | null;
}

export const VERA_MODES: Record<VeraMode, VeraModeConfig> = {
  ask: {
    id: 'ask',
    label: 'Ask',
    description: 'Quick, sourced, conversational answers. No deep tool fan-out.',
    maxSteps: 3,
    allowedTools: ['check_ioc', 'lookup_cve', 'lookup_cisa_kev', 'enrich_actor', 'unified_search', 'get_relationships'],
  },
  investigate: {
    id: 'investigate',
    label: 'Investigate',
    description: 'Multi-step agent reasoning. Each step is audited before the next.',
    maxSteps: 8,
    allowedTools: null,
  },
  draft: {
    id: 'draft',
    label: 'Draft',
    description: 'Produces a TLP-marked report with citations. Same engine as Copilot.',
    maxSteps: 10,
    allowedTools: null,
  },
  challenge: {
    id: 'challenge',
    label: 'Challenge',
    description: 'Adversarial: stress-tests your read, lists counter-hypotheses, flags bias.',
    maxSteps: 4,
    allowedTools: [
      'unified_search',
      'get_relationships',
      'actor_timeline',
      'actor_cves',
      'lookup_cve',
      'lookup_cisa_kev',
    ],
  },
};

export function getVeraMode(id: string): VeraModeConfig {
  const m = VERA_MODES[id as VeraMode];
  return m ?? VERA_MODES.ask;
}

/**
 * System prompt per mode. Distinct from the agent's `buildSynthesizerPrompt` —
 * these are shorter, conversational, and cite every claim with a bracketed
 * source number.
 *
 * Format rule (all modes):
 *   - Plain prose, no JSON blocks.
 *   - Every factual claim MUST end with a citation like [1], [1,3], or [tool_name].
 *   - If a tool returned no data, OMIT the section — never write "no data".
 *   - Refuse to assert anything not present in tool results.
 */

/**
 * Build the user prompt fed to Vera after tool execution completes.
 *
 * The agent orchestrator hands the final tool-results block; Vera turns that
 * into a mode-appropriate reply. Format is intentionally simple — the LLM does
 * the styling.
 */
