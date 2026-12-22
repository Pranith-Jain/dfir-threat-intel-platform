# ADR 0043: Runtime sensors and Skills are evidence planes, not inferred intent

## Status

Accepted.

## Context

Cloud audit logs and agent traces do not describe every process, self-hosted model, MCP server,
container, or network connection. Linux eBPF sensors and network-flow systems can close part of
that gap, but encrypted traffic metadata cannot prove prompt content, response content, or the
business intent of a connection. Treating a destination IP or TLS name as a model invocation would
create a false security conclusion.

Agent Skills are also part of the deployed AI estate. A `SKILL.md` file can materially change an
agent's instructions, declared tools, and expected network reach. Denali previously inventoried
source frameworks, models, MCP tools, and application capabilities but did not retain Skills as a
distinct governed asset.

## Decision

### Metadata-only runtime sensor evidence

Denali accepts a bounded, operator-supplied OCSF evidence bundle through
`denali-runtime-sensor-import`. Version 1 supports Process Activity (`1007`), Network Activity
(`4001`), and HTTP Activity (`4002`) records produced by an eBPF or network-flow normalization
pipeline. The bundle manifest identifies the sensor and capture interval, declares whether process
and/or network capture was enabled, and records completeness and explicit loss signals.

The importer:

- creates one `runtime_sensor` inventory asset from the manifest;
- retains allowlisted process, container, Pod, destination, protocol, outcome, and HTTP-method
  metadata as activity;
- stores immutable file and record SHA-256 digests and source locators, not raw event payloads;
- never stores command arguments, environment variables, URLs, headers, packet payloads, prompts,
  or responses;
- reports capture interruption and loss as partial coverage;
- reports disabled process or network planes as `not_supported`; and
- rejects path escapes, oversized artifacts, duplicate JSON keys, ambiguous workload bindings, and
  unbounded record counts.

A workload entity is linked to an existing `ai_workload` only when a bounded manifest binding
matches the exact observed container UID and/or Pod UID. An event name, binary name, label, IP, or
repository name is insufficient. Deferred same-tenant resolution may attach the relationship after
the independently collected asset exists.

Denali maintains a narrow catalog of provider API hostnames. An exact hostname match records
`ai_endpoint_observed=true` with attribution basis `provider_api_endpoint`. It explicitly records
`ai_operation_observed=false`. This proves a connection to that provider endpoint, not which model
was invoked, whether a prompt was sent, whether a response succeeded, or whether the activity was
authorized.

The first release was an offline evidence importer. REG-009 adds a package-local reference sender
for the reviewed hosted runtime-evidence gateway, reusing its tenant-resolved identity, durable
PostgreSQL receipts/jobs, bounded sender checkpoint and explicit backpressure/loss receipts. It
does not deploy an eBPF DaemonSet, add an arbitrary streaming endpoint, or claim accepted
continuous production monitoring. Collection adapters and hosted acceptance remain separately
gated.

### Governed Skill inventory

Repository collection discovers `SKILL.md` files, including conventional `.agents`, `.claude`,
`.codex`, and `.github` directories. Each file becomes an `ai_skill` asset with:

- canonical repository and immutable revision;
- exact repository-relative path;
- SHA-256 digest and byte count;
- bounded declared name, description, version, owner, review status, license, compatibility,
  tools, capabilities, and network destinations when present; and
- a `defined_in` relationship to the exact repository.

The connector never executes a Skill and never retains its instruction body. Evidence retains the
digest and declared metadata only. Missing, invalid, aliased, duplicate-key, non-UTF-8, or oversized
frontmatter makes repository Skill coverage partial. Co-location does not prove that an agent uses
a Skill; a future `uses` edge requires an independent exact declaration or runtime observation.

## Consequences

- Denali can show process and network behavior that provider audit logs miss while preserving the
  difference between observation, identity, and security conclusion.
- Sensor coverage can be evaluated independently from provider runtime coverage.
- Skills can be reviewed, owned, approved, marked unwanted, and tracked by digest without exposing
  their potentially sensitive instructions.
- Continuous sensor deployment, collection adapters, network baselining, and new cross-system
  detections remain separate reviewed increments with live acceptance requirements; the reference
  transport alone is not a production-monitoring claim.
