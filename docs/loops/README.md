# Loop Templates

Reusable **agentic workflow templates** for this repo's recurring dev workflows, in the
[loops.elorm.xyz](https://loops.elorm.xyz/loops) schema. Each loop is a goal + max
iterations + a between-iteration check + an exit condition + anti-gaming guardrails,
designed to be driven by an agent (e.g. Claude Code's `/loop` skill).

See [`../LOOP-ENGINEERING.md`](../LOOP-ENGINEERING.md) for how these relate to the
runtime loop engine in `api/src/lib/agent/`.

## How to use

Copy a loop's **Kickoff Prompt** into the agent (e.g. `/loop` in Claude Code). The agent
self-paces, running the between-iteration check each pass and stopping when the exit
condition is met or max iterations is reached. **Never weaken the check command or exit
criteria to force success** — if stuck, the loop says to stop and report blockers.

## Templates

| Loop                                                        | When to run                                        | Exit when                                                                               |
| ----------------------------------------------------------- | -------------------------------------------------- | --------------------------------------------------------------------------------------- |
| [Deploy From Root](deploy-from-root.md)                     | Any frontend / prod change                         | Deploy succeeded from repo root + `smoke --slow` green                                  |
| [Canary After Deploy](canary-after-deploy.md)               | After `wrangler deploy` returns                    | Public pages 200 + MCP auth-gate 401 + `smoke` green                                    |
| [Social Crosspost](social-crosspost.md)                     | Publishing a case-study/blog asset to X + LinkedIn | Both platforms `status: posted` with `postUrl` captured                                 |
| [Provider Verify Live](provider-verify-live.md)             | After editing `api/src/providers/`                 | No adapter returns status-ok-but-empty against live upstream                            |
| [Build Until Green](build-until-green.md)                   | Before shipping                                    | Build + budgets + both `tsc` passes clean                                               |
| [API Tests Unsandboxed](api-tests-unsandboxed.md)           | After editing `api/src/routes/`                    | `api/` vitest (incl. `test/routes/`) exits 0 locally                                    |
| [Briefing Cron Safety](briefing-cron-safety.md)             | After touching briefing crons                      | ≤1 build/invocation + <50 subrequests                                                   |
| [MCP Mirror](mcp-mirror.md)                                 | After editing `worker/mcp-server.ts`               | PR open on standalone `dfir-mcp-server` with mirrored diff                              |
| [Typecheck Until Clean](typecheck-until-clean.md)           | Before shipping / clearing type debt               | All three `tsc` projects report 0 errors                                                |
| [Route Schema Contract](route-schema-contract.md)           | After editing an `api/src/routes/` handler         | `validate()` schema mirrors handler reads; contract test green                          |
| [Upload Route Hardening](upload-route-hardening.md)         | After adding/changing a file-upload route          | Multipart + own cap; integration test mounts real middleware, exits 0                   |
| [IOC Subrequest Budget](ioc-subrequest-budget.md)           | After changing the IOC fan-out                     | <50 subrequests + one `primeBatch` / one `flushBatch`                                   |
| [CSP Nonce Sanity](csp-nonce-sanity.md)                     | After touching `worker/csp.ts` / `index.html`      | Page hydrates, zero CSP console violations                                              |
| [Lighthouse Until Budget](lighthouse-until-budget.md)       | Perf work on the frontend                          | Bundle budgets pass + CWV within target, no metric regressed                            |
| [Security Review The Diff](security-review-the-diff.md)     | Before merging a branch                            | Fresh security review surfaces zero new findings                                        |
| [D1 Migration Apply & Verify](d1-migration-apply-verify.md) | After adding a D1 migration                        | Live schema matches code reads/writes; remote applied only on confirm                   |
| [Rebase Before Deploy](rebase-before-deploy.md)             | Right before deploying                             | Branch is on latest `origin/main` + `build:check` green                                 |
| [PCMedicalist Sync](pcmedicalist-sync.md)                   | After adding a PCMedicalist feed digest/surface    | Slim manifest built, latest digest has posts + 9+ layers, deep-dive smoke returns items |
| [CTI Verticals Sync](cti-verticals-sync.md)                 | After editing a bookmark-gap build script          | All 8 manifests meet count floors with <20% fetch failures                              |
| [AI Security Sync](ai-security-sync.md)                     | Rebuilding `public/data/ai-security/`              | Non-zero matrix tools + incidents, `escape-parity.json` has `checkedAt`                 |
| [AI Threat Actors Sync](ai-threats-sync.md)                 | Rebuilding `public/data/ai-threats/`               | Non-zero index count, per-slug bodies exist, all 3 `tsc` projects clean                 |
| [ETDA Actors Sync](etda-actors-sync.md)                     | APT actor DB older than 7 days                     | Rebuilt APT index counts verified, both `tsc` projects clean                            |
| [Feed Curation Re-audit](feed-curation-re-audit.md)         | IOC feed rot audit / registry update               | 0 unhealthy registered feeds, observed row counts match the audit                       |
| [Threat Intel Sync](threat-intel-sync.md)                   | Rebuilding `public/data/threat-intel/`             | Non-zero CVE/IOC/KEV counts, sector briefs and KEV body present                         |

Each repo-specific template above encodes a documented operational lesson for this repo,
so the agent inherits the footguns (dual-worker deploy, silent provider rot, sandbox-only
API tests, 50-subrequest cron cap, blocked MCP-repo main) instead of rediscovering them.

## Generic loops

Loops that apply to almost any project, lightly adapted to this repo's commands and
branch/auto-merge workflow.

| Loop                                                    | When to run                                        | Exit when                                           |
| ------------------------------------------------------- | -------------------------------------------------- | --------------------------------------------------- |
| [Ship PR Until Green](ship-pr-until-green.md)           | Implementing a change end-to-end                   | All PR CI checks pass                               |
| [De-Sloppify Pass](de-sloppify-pass.md)                 | After implementation                               | A fresh read finds nothing to clean + lint green    |
| [Coverage Until Threshold](coverage-until-threshold.md) | Raising test coverage                              | Coverage ≥ threshold with meaningful tests          |
| [PR Self-Review](pr-self-review.md)                     | Before opening a PR                                | A fresh review pass finds nothing actionable        |
| [Spec-First Ship](spec-first-ship.md)                   | Implementing from a `docs/superpowers/specs/` spec | Every checklist item implemented + tested           |
| [A11y Until Clean](a11y-until-clean.md)                 | After editing `src/components/` or `src/pages/`    | jsx-a11y passes + a real a11y review finds nothing  |
| [Dependency Bump](dependency-bump.md)                   | Updating dependencies                              | Deps current; typecheck/build/tests/audit all green |

## CTI / DFIR development loops

Loops for building the AI-powered CTI platform + DFIR toolkit — tied to this repo's
actual surfaces (the investigator agent, provider adapters, `/api/v1` routes, detection
content, report QA).

| Loop                                                  | Task                    | Exit when                                                 |
| ----------------------------------------------------- | ----------------------- | --------------------------------------------------------- |
| [Debug Systematically](debug-systematically.md)       | Debugging               | Reproduction passes + root cause addressed (not masked)   |
| [Add Agent Tool](add-agent-tool.md)                   | New tool                | Planner selects + uses the new investigator tool in a run |
| [Add Provider](add-provider.md)                       | New integration         | New adapter returns real data via `check_ioc`, in budget  |
| [Add CTI Endpoint](add-cti-endpoint.md)               | New feature             | New `/api/v1` route registered, schema-contracted, tested |
| [Audit Provider Coverage](audit-provider-coverage.md) | Auditing                | Honest live/empty coverage map across every IOC type      |
| [Audit Security Posture](audit-security-posture.md)   | Auditing                | Every exposure class checked; findings fixed or accepted  |
| [Detection Rule Quality](detection-rule-quality.md)   | Detection engineering   | Rule validates, matches TPs, zero benign matches          |
| [Optimize Hot Path](optimize-hot-path.md)             | Optimisation            | Target latency met, <50 subrequests, correctness intact   |
| [Report Quality QA](report-quality-qa.md)             | Quality                 | QA score ≥ threshold, no unsupported claims               |
| [Prompt Injection Resist](prompt-injection-resist.md) | LLM safety              | Adversarial intel can't hijack the agent or poison output |
| [Incident Rollback](incident-rollback.md)             | Ops / incident response | Prod healthy again + emergency valves reset               |
| [Feed Onboarding](feed-onboarding.md)                 | New content feed        | Feed parses real items into the aggregate, in budget      |
| [STIX Roundtrip](stix-roundtrip.md)                   | DFIR interop            | Export re-imports losslessly; external bundles parse      |
