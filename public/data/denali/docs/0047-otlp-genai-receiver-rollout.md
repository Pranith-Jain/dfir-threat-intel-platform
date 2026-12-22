# ADR 0047: OTLP GenAI receiver rolls out through a dark compatibility release

## Status

Accepted implementation boundary for MESH-002. Release A compatibility is merged. The Release B
authenticated receiver is implemented in the revision that updates this status, but that revision
is not by itself proof of protected deployment or hosted operation. A package-local
metadata-recipe sender implements the deterministic positive transport path. A real isolated
Eiger instrumentation bridge and hosted positive/negative acceptance remain required before
MESH-002 can be called accepted or OTLP can be described as a production source.

## Context

ADR 0046 defines the executable `denali.otlp_genai.metadata.v1` privacy profile. Turning that
profile into a hosted source changes several independently important contracts at once: wire
decoding, sender authentication, tenant resolution, durable request replay state, sanitized object
staging, receipts, workers, coverage, retention, and browser presentation. Shipping all of those
behind a newly reachable route would make database compatibility and rollback depend on an
unreviewed external path.

Denali therefore needs an intermediate release that makes every existing reader and worker
understand the future source while leaving production intake impossible. This is a deployment
compatibility step, not a smaller definition of MESH-002.

## Decision

### Release A: compatibility and deterministic projection

The first release adds:

- an in-memory decoder for binary OTLP/HTTP `ExportTraceServiceRequest` and
  `ExportLogsServiceRequest` messages;
- exact `ScopeSpans.schema_url` and `ScopeLogs.schema_url` negotiation against ADR 0046;
- hard request, resource-group, scope-group, record, identifier, type, time, loss-counter, and
  canonical-projection bounds;
- deterministic metadata-only projection and deterministic ZIP packaging containing only
  `manifest.json` and `projection.json`;
- an OTLP connector that creates runtime activity but no durable inventory identity assertion;
- normalization-worker support under the existing leased receipt/job, evaluation, and cleanup
  chain;
- migration 038, which makes existing schema readers forward-compatible and adds tenant-bound
  ingress-attempt and append-only projection records;
- explicit health states for missing projection, unsupported normalization, unknown normalization
  coverage, upstream loss, unmapped metadata, redacted families, and rejected OTLP requests; and
- read-only browser presentation of OTLP health when such evidence exists.

Release A intentionally adds no OTLP route, browser enrollment option, machine enrollment
contract, public callback, presigned raw upload, Platform capability, CLI command, provider grant,
or response authority. The existing human enrollment and signed sensor routes continue to accept
only `openshell` and `runtime_sensor`.

### Decode before persistence

The pure decoder has no tenant or transport input. The Release B receiver authenticates first,
resolves the sensor and Denali tenant server-side, bounds the raw request, decodes and projects it in
memory, and discards the raw bytes. Only the deterministic sanitized ZIP may enter private object
storage. Raw OTLP bytes, prompt/response content, span names, status messages, log bodies, unknown
attribute names or values, and rejected values are never persisted or logged.

Empty valid OTLP requests are acknowledged without creating an upload, receipt, job, or coverage
claim. Nonempty accepted requests use `source_contract=otlp_genai`, schema `1`,
profile `denali.otlp_genai.metadata.v1`, and `transport_kind=server_projection`. The legacy
sources retain the default `client_presigned` transport.

### Persistence and provenance

Migration 038 is forward-only and preserves old writers:

- existing upload rows receive `transport_kind=client_presigned`;
- legacy inserts may omit the column and retain that default;
- an OTLP upload must use `server_projection`;
- an ingress attempt is bound by composite tenant, sensor, key, epoch, source, schema, upload, and
  receipt identity;
- replay uniqueness is scoped to tenant, sensor, epoch, and request digest;
- log activity identity is scoped to the immutable receipt, safe projected-record digest, and an
  occurrence ordinal for otherwise indistinguishable duplicates, so retries are stable while
  separate receipts and duplicate records cannot collide;
- an accepted attempt must name the exact matching evidence receipt and projected upload;
- projection rows are append-only and require an exact OTLP evidence receipt;
- redaction families are sorted, unique, bounded, and drawn from the closed profile list; and
- terminal request-digest records become eligible for deletion after their immutable seven-day
  deadline and are deleted in bounded, skip-locked batches by the minute reconciler. This is a
  best-effort convergence deadline rather than an at-most-seven-day guarantee during a database,
  scheduler, or deployment outage.

No OTLP row can exist through a production API in Release A. This lets the migration deploy before
the external protocol without creating mixed-version OTLP traffic. Rollback to pre-038 application
code remains safe while intake is dark because old writers tolerate the new defaulted columns and
no OTLP rows are created. After Release B enables intake, application rollback must use a reviewed
OTLP-aware revision; the migration itself is never reversed or edited.

### Release B: authenticated receiver and hosted acceptance

The second release adds the full MESH-002 transport rather than treating Release A as feature
completion. This revision implements the receiver and package-local sender portions:

- one-time, expiring, administrator-created OTLP sensor enrollment;
- Ed25519-authenticated trace and log endpoints with server-resolved tenant and active sensor
  epoch;
- a separate atomic wire-admission transaction that revalidates signed context against a
  post-lock wall-clock decision, bounds nonce retention, and charges capped durable sensor,
  tenant, and deployment request/byte counters before replay or projection;
- exact limits of 120 requests/64 MiB per sensor-minute, 1,000 requests/512 MiB per tenant-minute,
  and 8,000 requests/4 GiB per deployment-minute, plus eight active attempts per sensor, 64 per
  tenant, and 32 active sensors plus 32 pending enrollments per tenant;
- a bounded Modal execution envelope of 20 API containers, ten inputs per container, and an
  eight-input target, while the minute reconciler may purge 10,000 terminal attempts per run;
- bounded concurrency, request replay/deduplication, sequence ordering, loss, rejection, and
  expiry transitions;
- sanitized private-object staging followed by one atomic upload/receipt/projection/job commit;
- retry, duplicate dispatch, timeout, stale lease, worker/API replacement, two-generation
  writer-quiescence cleanup with verified object absence, disable, rotation, and teardown
  behavior;
- fixed non-echo error codes and structured identifiers without payloads or credentials; and
- a package-local metadata-recipe sender with owner-only durable state, a shared monotonic
  trace/log/loss sequence, deterministic in-memory Protobuf construction, exact durable-ack
  validation, bounded retry, and explicit loss reporting.

Implementation is not acceptance. The sender accepts a closed metadata recipe; it is not a
generic OpenTelemetry exporter and does not itself prove Eiger instrumentation. Release B still
requires a real isolated Eiger-to-recipe bridge and hosted positive and negative acceptance
proving tenant isolation, raw-content exclusion, unsupported/redacted coverage, correlation,
exactly-once committed effects, lifecycle cleanup, and recovery across API/worker replacement. A
separate controlled signed harness must exercise malformed, content-bearing, unsupported, and
cross-tenant negative cases because the reference sender rejects them locally. Until those gates
pass, the receiver and sender are implemented code only and are not a production source claim.

The repository also carries a development-only fixed negative verifier for signed auth, replay,
binding, framing, and malformed-Protobuf non-echo behavior. It hard-refuses production targets and
arbitrary inputs. This closes neither the real Eiger bridge requirement nor the hosted privacy,
cross-tenant, lifecycle, replacement, capacity, cleanup, and exactly-once matrix.

No handler may accept a tenant UUID, Organization ID, object key, source contract, or sensor epoch
from OTLP payload attributes or client-controlled routing. No process-local counter, lock, queue,
or result dictionary may own durable correctness.

## Consequences

- Database and worker compatibility can be deployed and rolled through the fleet before any new
  external traffic exists.
- OTLP content is removed before persistence rather than cleaned up after ingestion.
- Provider-native runtime telemetry and profile-conforming metadata-only OTLP GenAI share the
  canonical activity,
  evaluation, detection, issue, and investigation model without asserting inventory identity.
- Health can distinguish absent, unsupported, partial, rejected, and complete evidence without
  turning zero records or missing projection into a safe conclusion.
- MESH-002 remains `in_progress` until the Release B revision is reviewed, merged,
  protected-deployed, and passes hosted Eiger bridge and signed-negative-harness acceptance.

## Verification

Release A requires:

- real trace and log Protobuf fixtures, invalid/oversized/empty/group/record/type/schema tests,
  deterministic canonicalization, duplicate-key handling, and non-materialization of unknown or
  content-bearing values;
- worker privacy, provenance, restart, duplicate dispatch, retry, cleanup, and coverage tests;
- PostgreSQL clean migration and populated pre-038 upgrade tests;
- source/transport, tenant, replay, projection, append-only, redaction, rejection-state, and
  bounded-retention constraints;
- browser tests proving OTLP health is visible while OTLP enrollment remains absent, including
  compatibility with a pre-OTLP health response during an independent frontend/backend rollout;
- the complete Python, Ruff, Modal compile, npm test, and production-build gates.

Release B additionally requires every MESH-002 acceptance item in ADR 0046 and the execution plan.
The implementation and PostgreSQL suites establish review evidence, not hosted acceptance.
