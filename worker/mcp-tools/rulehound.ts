/**
 * MCP tools for the Rulehound MITRE ATT&CK detection-rule catalog.
 *
 * Data is the public Google Sheet mirror in public/data/rulehound/ read via
 * env.ASSETS. Registered from worker/mcp-server.ts; mirrored into the
 * investigator agent bridge in api/src/lib/agent/mcp-bridge.ts.
 */
import { z } from 'zod';
import type { McpToolHost } from './host';
import { untrustedToolResult } from './core';
import {
  loadRulehoundIndex,
  filterRulehoundRules,
  getRulehoundRule,
  rulehoundCacheStats,
} from '../lib/rulehound-manifest';

export function registerRulehoundTools(h: McpToolHost): void {
  const ASSETS = h.env.ASSETS;

  h.tools(
    'rh_search_rules',
    'Search the Rulehound catalog of ~12k MITRE ATT&CK detection rules from Sigma, Splunk, Elastic, Sublime, Panther and Anvilogic. Filter by free text, rule source, severity, ATT&CK tactic/technique ID, or platform/log source. Returns slim rules with upstream source URLs — the rule body itself stays at its repository.',
    {
      q: z.string().optional().describe('Free text over title, rule ID, technique IDs/names, source and platform'),
      source: z
        .string()
        .optional()
        .describe(
          'Sigma Rules, Splunk Security Content, Elastic Detection Rules, Sublime Rules, Panther Rules, Anvilogic Forge'
        ),
      severity: z.string().optional().describe('critical, high, medium, low, info'),
      tactic: z.string().optional().describe('ATT&CK tactic name or ID, e.g. "Initial Access" or TA0001'),
      technique: z.string().optional().describe('ATT&CK technique ID, e.g. T1055.009'),
      platform: z.string().optional().describe('Platform / log source substring, e.g. "windows" or "endpoint"'),
      limit: z.number().int().min(1).max(200).optional().describe('Page size (default 25, max 200)'),
      offset: z.number().int().min(0).optional().describe('Result offset for paging'),
    },
    async ({ q, source, severity, tactic, technique, platform, limit, offset }) => {
      if (!ASSETS) return untrustedToolResult({ error: 'assets_unavailable' });
      const idx = await loadRulehoundIndex(ASSETS);
      const res = filterRulehoundRules(idx, {
        q,
        source,
        severity,
        tactic,
        technique,
        platform,
        limit: limit ?? 25,
        offset: offset ?? 0,
      });
      return untrustedToolResult({
        total: res.total,
        returned: res.returned,
        offset: res.offset,
        source: idx.source,
        syncedAt: idx.syncedAt,
        rules: res.rules,
      });
    }
  );

  h.tools(
    'rh_get_rule',
    'Return one Rulehound detection rule by its Rule ID (UUID), including all MITRE ATT&CK tactics and techniques it maps to and its upstream repository URL.',
    {
      id: z.string().describe('Rule ID (UUID) from rh_search_rules'),
    },
    async ({ id }) => {
      if (!ASSETS) return untrustedToolResult({ error: 'assets_unavailable' });
      const idx = await loadRulehoundIndex(ASSETS);
      const rule = getRulehoundRule(idx, id);
      if (!rule) return untrustedToolResult({ error: 'rule_not_found', id });
      return untrustedToolResult({ rule, sourceUrl: idx.sourceUrl });
    }
  );

  h.tools(
    'rh_stats',
    'Rulehound catalog stats: unique rule count, per-tactic tab counts, rule-source breakdown, severity distribution and edge cache state.',
    {},
    async () => {
      if (!ASSETS) return untrustedToolResult({ error: 'assets_unavailable' });
      const idx = await loadRulehoundIndex(ASSETS);
      return untrustedToolResult({
        counts: idx.counts,
        tabs: idx.tabs,
        ruleSources: idx.ruleSources,
        syncedAt: idx.syncedAt,
        sourceUrl: idx.sourceUrl,
        license: idx.license,
        cache: rulehoundCacheStats(),
      });
    }
  );
}
