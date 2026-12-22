# ADR 0048: Agent Beacon ingestion starts with a metadata-only compatibility release

## Status

Accepted design boundary for MESH-003. Release A compatibility and migration 040 were deployed to
production at `b7643ca3a4095823c9a1d9714a71dcf5657e3e1d`. Release B from PR 185 is included in the
protected production deployment of `bfa70721d8f521b114c94e8d5a9c148d7de5d902`; see the
[activation deployment record](../product/agent-beacon-activation-deployment-2026-12-21.md).
Activation is not hosted acceptance; the isolated Eiger positive/negative matrix remains required.

## Context

[Agent Beacon](https://github.com/Asymptote-Labs/agent-beacon) already collects and normalizes
telemetry from agent harnesses. Denali should consume a selected metadata subset instead of
duplicating Beacon's harness collectors or accepting its full JSONL as a general event stream.

Beacon events can contain prompts, messages, command lines, tool arguments and results, file
paths and diffs, user and host identity, policy explanations, arbitrary fields, credentials, and
other customer content. Upstream event, endpoint-agent, and harness versions can also move
independently. Treating every future upstream field or revision as compatible would silently
expand Denali's retention boundary and make missing mappings look complete.

The existing hosted runtime-evidence gateway already provides tenant-bound enrollment, signed
archive delivery, durable receipts, leased normalization, deterministic evaluation, loss and
ordering state, payload cleanup, and operational health. Activating a new source at the same time
as its profile, worker, migration, sender, and browser controls would make a mixed-version
deployment and rollback depend on a newly reachable path. MESH-003 therefore uses the same
compatibility-then-activation sequence as ADR 0047.

## Decision

### Metadata-only profile

The executable profile is `denali.agent_beacon.metadata.v1` in
`src/denali/agent_beacon_profile.py`. It accepts only strict JSON objects with this exact upstream
identity:

| Field | Supported value |
| --- | --- |
| Upstream project | `Asymptote-Labs/agent-beacon` |
| `vendor` | `beacon` |
| `product` | `endpoint-agent` |
| Beacon event schema | `1.0` |
| `event.kind` | `agent_runtime` |

Supported non-repeat event actions begin with `agent`, `approval`, `command`, `context`, `file`,
`gateway`, `mcp`, `model`, `policy`, `prompt`, `session`, `subagent`, or `tool`. The profile maps a
closed subset of action, harness, model, tool, MCP, approval, policy, command outcome, file
metadata, destination, timing, trace, token-count, status, and CI-run metadata. Stable source
identifiers that are useful for correlation are hashed before retention where the profile calls
for a digest. A source identifier remains evidence; it does not by itself establish an exact
workload, user, repository, or policy relationship.

The projection never retains prompt or response text, messages, system context, command lines or
output, tool arguments or results, file paths or diff content, user identity, hostnames, working
directories, MCP resources, policy or approval explanations, raw records, headers, credentials,
or arbitrary fields. Credential-shaped values in otherwise allowlisted metadata are removed. The
worker validates the closed projection again before canonical publication.

Every projected record carries mapping provenance:

- the exact Denali profile name;
- sorted known-but-unmapped top-level field names from the reviewed schema vocabulary;
- counts of unknown fields without their names or values;
- a count of content-bearing fields removed before transport; and
- a count of mapped metadata values removed by the closed type, grammar, or credential checks.

Known unmapped fields, unknown counts, unsupported records, inferred fidelity, source loss, and
metadata redaction make coverage partial. Removed content remains explicitly counted, while its
expected exclusion under this metadata-only profile does not by itself claim missing metadata or
a safety conclusion. A file containing no supported event fails projection instead of producing
an empty success.

### Upstream version and provenance

The deterministic archive contains only `manifest.json` and `events.jsonl`. Its manifest records:

- the exact upstream project, vendor, product, and accepted schema version;
- the distinct endpoint-agent versions observed in projected `endpoint.agent_version` fields;
- the distinct harness versions observed in projected `harness.version` fields;
- source, mapped, skipped, content, unknown, and redacted-metadata counts;
- skipped counts by the closed reasons `repeat`, `unsupported_action`,
  `unsupported_event_kind`, `unsupported_product`, and `unsupported_schema`; and
- sorted known unmapped fields plus explicit capture completeness and closed loss signals. The
  signed summary separates the field/count contribution of skipped records so their redaction,
  content, unknown, and known-unmapped provenance cannot disappear from coverage merely because
  the source record itself was not retained.

The worker recomputes retained-record summaries and observed version sets from `events.jsonl`,
then verifies that the signed total equals retained projections plus the bounded skipped-record
provenance sub-summary. It rejects a manifest whose arithmetic or closed shapes do not match. The
upstream project string and schema `1.0` are the
compatibility boundary; they are not a claim that every Beacon commit, endpoint-agent release, or
harness release is accepted. A new schema, product, action family, retained field, or changed
meaning requires a reviewed profile revision and explicit coverage behavior. `latest` and silent
fallback are not supported versions.

### Release A: dark compatibility

Release A adds:

- the pure, bounded JSONL projection and deterministic archive builder;
- a package-local `denali-agent-beacon-sender` that reuses the existing owner-only identity,
  spool, retry, checkpoint, signed archive upload, and loss machinery;
- an Agent Beacon connector that produces a server-bound runtime-sensor assertion and canonical
  runtime activity without manufacturing harness, user, or workload inventory identity;
- normalization-worker privacy and provenance enforcement under the existing durable receipt,
  evaluation, behavioral-reasoning, and cleanup chain;
- common health and read-model compatibility for `source_contract=agent_beacon`;
- migration 040, which widens existing source-contract and archive-transport constraints and
  digest indexes so a later activation can write Agent Beacon rows without breaking older
  readers in the deployed fleet; and
- read-only browser type and presentation compatibility if Agent Beacon health records exist in a
  future or rolling-deployment response.

Release A deliberately adds no human API value for creating an Agent Beacon enrollment, browser
enrollment option, pre-created enrollment or sensor, new public callback, new provider grant,
shared Platform capability, MCP tool, Transilience CLI operation, or response authority. The
package-local sender is present so its projection and transport contract can be reviewed, but it
cannot enroll a new source while the server-side enrollment writer remains closed. Machine upload
and loss readers recognize the future source only for rolling-deployment compatibility; an
authenticated request cannot exist without a server-created, source-bound enrollment and key.

The migration is append-only and is not activation. While intake remains dark, no Agent Beacon
row can be created through the supported product path. Pre-040 application code remains safe to
run during rollback because old writers continue to use their existing values and no new-source
rows exist. Migration 040 is never reversed or edited.

### Release B: activation and acceptance

Release B activates MESH-003 after Release A was reviewed, merged, migrated, and rolled through the
hosted fleet. It:

- add `agent_beacon` to the administrator-only enrollment request contract and browser selection;
- expose the source-specific installation and one-time enrollment guidance only after the writer
  is active;
- use the existing Ed25519 identity, server-resolved tenant and environment, checksum-bound
  private archive upload, immutable receipt, ordering/loss, durable worker, evaluation, health,
  disable, rotation, delete, retention, and cleanup contracts without accepting a tenant selector;
- prove that the package-local adapter consumes customer-managed Beacon JSONL and does not install,
  fork, or duplicate Beacon collectors; and
- keeps hosted positive and negative acceptance as a separate gate before Agent Beacon is
  described as an accepted production source.

Activation acceptance requires an isolated Eiger source and a separately controlled signed
negative harness. Evidence must cover valid enrollment and key lifecycle; invalid, expired,
replayed, wrong-environment, revoked, and cross-tenant identity; supported and unsupported
upstream versions; mapped, known-unmapped, unknown, content-bearing, credential-shaped, repeated,
and malformed records; size and record bounds; in-order, out-of-order, duplicate, divergent,
gap, loss, late, and skewed delivery; API and worker replacement; retry, timeout, failure, stale
lease, and duplicate dispatch; exactly-once committed effects; visible partial coverage; payload
cleanup; disable and delete; and retained evidence history. The record must prove that no raw
Beacon JSONL, prompt, response, command, tool payload, file path, customer credential, Anna
resource, or customer destination was retained or reached.

### Rollback

Before Release B, rollback may use a pre-040 application revision because the source is dark and
no Agent Beacon rows are supportably writable. The forward migration stays applied.

After activation, rollback first removes the browser creation option and closes the enrollment
writer, then disables or revokes Agent Beacon sensors, stops new delivery, lets accepted durable
jobs and cleanup converge, and verifies health and object deletion. Application rollback must use
an Agent-Beacon-aware Release A revision that can read retained source rows. It must not roll back
to pre-040 code while Agent Beacon enrollments, sensors, receipts, jobs, activities, or health
records remain. Immutable receipts and canonical evidence follow the ordinary retention policy;
rollback does not delete or rewrite them to hide the source.

## Consequences

- Denali reuses Beacon's cross-harness collection rather than rebuilding harness-specific agents.
- Privacy projection happens on the sender host before bytes enter Denali's spool or hosted
  transport, and the worker independently validates the safe form.
- Upstream versions, unmapped fields, unsupported records, and removed content remain explicit
  provenance and coverage instead of silently expanding the accepted schema.
- Compatibility can be deployed and rolled back without enabling a new production source.
- The package-local sender and reader code existing in Release A are not evidence of reachability,
  deployment, continuous collection, or acceptance.

## Verification

Release A requires projection and worker tests for strict JSON, duplicate keys, deterministic
archives, profile and provenance validation, supported and unsupported action/schema behavior,
content and credential exclusion, source file replacement/mutation, size and record bounds,
canonical activity mapping, coverage degradation, signed contract mismatch, durable receipt
normalization, health compatibility, migration clean install and upgrade, and absence of human or
browser enrollment activation. The Platform declaration remains `no_external_change` because the
shared CLI/MCP surface and supported external capability set do not change.

Release B additionally requires admin/member authorization, server-resolved tenant/environment,
browser contract, one-time-token clearing, sender command, privacy wording, lifecycle, and rollback
tests. A [bounded development negative verifier](../development/agent-beacon-negative-verifier.md)
implements a fixed signed transport, binding, replay, conflict, upload, and non-echo subset. It
cannot observe the asynchronous worker or cleanup, and its presence or deployment does not close
any hosted gate. These checks are review evidence only. Protected deployment may move MESH-003 to
`deployed`; the hosted acceptance record remains required before it can become `accepted`.
