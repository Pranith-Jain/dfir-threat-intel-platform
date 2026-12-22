# ADR 0045: Hosted runtime evidence uses tenant-bound sensor identity and durable receipts

## Status

Accepted design. The receiver, workers, evaluation chain, health surface, OpenShell reference
sender and runtime-sensor reference sender are implemented incrementally under REG-002 through
REG-009; hosted end-to-end acceptance remains separately gated by the
[AI runtime security execution plan](../product/ai-runtime-security-execution-plan-2027.md).

## Context

Denali can normalize bounded OpenShell evidence and OCSF process/network evidence, but those
contracts currently enter through offline import paths. Continuous hosted collection needs a
receiver that remains correct across API and worker replacement, preserves source ordering and
loss, and cannot let a sensor select another tenant. It must not become a general event lake or a
new path for prompt, response, credential, or arbitrary source-payload retention.

The hosted request boundary normally uses Clerk and the active Organization. A non-interactive
runtime sensor cannot use a person's browser session, so its protocol needs equivalent,
reviewable authorization. The protocol must preserve the existing hosted topology and database
truth: the API is the authorization boundary, PostgreSQL owns durable state, transient evidence is
private and encrypted, and Modal workers receive durable identifiers only.

## Decision

### Scope and versioning

Version 1 accepts only the two contracts already implemented in this repository:

- the OpenShell OCSF, policy, and prover bundle; and
- the metadata-only OCSF runtime-sensor bundle defined by ADR 0043.

Every batch declares one supported contract and schema version. The server records the requested
and resolved versions. Unsupported versions are rejected before durable acceptance and update the
sensor's bounded health metadata without retaining the payload. OTLP uses the separately reviewed
server-projection transport in [ADR 0047](0047-otlp-genai-receiver-rollout.md). Agent Beacon's
mapping and privacy review is complete in
[ADR 0048](0048-agent-beacon-metadata-profile-and-rollout.md), but its Release A archive and loss
readers are dark compatibility only: the human API and browser cannot create the source-bound
enrollment, and activation remains a separate release. Tetragon and Falco use this transport only
after their own mapping and privacy reviews. This receiver is not an arbitrary JSON, log, trace,
or packet ingestion endpoint.

Version 1 uses the exact outer-bundle schema value `1` for `openshell` and `runtime_sensor`, and
the dark compatibility registry reserves the same value for future `agent_beacon` archives.
Requested and resolved values are stored separately even though they are equal in this first
exact-match registry. Values such as `v1`, `1.0`, `01`, `runtime-sensor.ocsf.v1`, and `latest` are
not aliases. Per-record OCSF versions, the OpenShell policy/prover versions, and Agent Beacon's
inner event schema remain independently validated evidence and are not transport schema
identifiers.

### Enrollment and sensor identity

An authenticated organization administrator creates an enrollment through a Clerk-protected
human route. The API resolves the active Clerk Organization to the internal Denali tenant UUID and
binds the enrollment to an environment, source contract, and optional exact workload. Neither the
browser nor sensor supplies an authoritative tenant identifier.

The API returns a high-entropy enrollment token once. PostgreSQL stores only its digest, expiry,
allowed contract, environment binding, creator, and use/revocation state. The token is bounded to
one successful enrollment and is never logged, returned again, placed in a job, or copied to
telemetry.

The sensor generates an Ed25519 key pair and exchanges the one-time token plus its public key at
the enrollment endpoint. The server resolves tenant and enrollment exclusively from the token
digest, consumes the token atomically, and assigns an opaque sensor and key identifier. Denali
stores the public key, never the sensor's private key. A sensor request signs a canonical envelope
containing method, route, sensor/key identifier, environment, timestamp, nonce, contract,
sequence interval, body digest, and declared object digest. The server requires:

- a supported signature version and algorithm;
- an active key whose enrollment, environment, and contract match the request;
- a timestamp inside the reviewed skew window;
- a unique, durably recorded nonce inside its replay window; and
- the exact canonical digest before accepting any state transition.

An identical batch digest remains idempotent, but replaying an enrollment token, nonce, or altered
signed request fails. Key rotation requires either an authenticated administrator or a request
signed by the active key and creates a new key version; it never overwrites key history. Disable,
revocation, and deletion prevent future ingestion immediately while retaining evidence and audit
history according to policy.

Sensor enrollment and batch endpoints are explicit exceptions to Clerk middleware only so this
protocol can authenticate them internally. They are not anonymous routes. Failure responses and
logs must not reveal whether a tenant, enrollment token, sensor, or key exists.

### Checksum-bound, two-phase delivery

Runtime bundles may be large, so the API does not hold them in process memory and does not start
background work from a request. Delivery has two phases:

1. A signed initiation request declares the contract and schema version, exact byte count and
   SHA-256 digest, sequence interval, source-observed interval, and content type. After bounds,
   identity, nonce, and rate checks, the server creates an expiring upload intent and returns a
   short-lived checksum-bound PUT for private encrypted object storage. The object key is derived
   by the server from the resolved tenant, sensor, and intent; it is never accepted from a client.
2. A separately signed completion request identifies the opaque intent. The API verifies object
   size and checksum from storage, then atomically creates the immutable batch receipt, advances
   ordering state, records any loss or contradiction, and creates a durable normalization job.
   Only that committed transaction is an acceptance acknowledgement.

An upload intent is not an accepted batch. An accepted receipt means only that Denali durably owns
the declared evidence and work; it does not mean normalization, evaluation, or a safety conclusion
completed. A signed loss receipt carries the missing sequence interval and loss reason without an
object and durably changes coverage to incomplete.

The private object store applies encryption, no-store response metadata, narrowly scoped Modal
access, a short lifecycle backstop, and no public read path. Payloads are deleted after terminal
success or terminal failure. Abandoned intents and rejected uploads are expired and deleted.
Durable rows retain digests, provenance, bounded status, and sanitized errors, not raw content.

### Idempotency, ordering, and time

Sequence numbers are monotonic within a sensor epoch. PostgreSQL owns the highest contiguous
checkpoint plus immutable receipt history:

- the same sensor epoch and batch digest returns the original receipt;
- the same sequence interval with a different digest records a contradiction and cannot replace
  either receipt;
- an out-of-order or late batch can be accepted, but the contiguous checkpoint advances only
  when all preceding intervals exist;
- a gap, explicit loss receipt, or sender buffer overflow makes coverage incomplete;
- a later batch may resolve a current gap, but it does not erase the historical loss or
  contradiction; and
- duplicate worker dispatch or lease recovery cannot duplicate normalized activities,
  evaluations, detections, or conclusions.

Server receipt time is authoritative for service freshness. Sensor-observed time is evidence only;
future, reversed, or excessive-skew intervals are retained as clock-health findings and cannot
rewrite receipt ordering.

A `gap_resolved` event names only the exact intersection between a newly accepted evidence
interval and the previously open union of `gap_detected` intervals. It is recorded even when an
out-of-order partial fill does not advance the contiguous checkpoint, and it never includes an
already received bridge sequence. Evidence/loss overlap is a contradiction regardless of which
receipt arrived first; a later evidence receipt may close current missingness without erasing the
immutable historical loss.

### Durable normalization and evaluation

PostgreSQL stores the receipt and normalization job before the API responds. A Modal worker is
spawned with only the durable job UUID. It claims a fenced lease, resolves the tenant and receipt
server-side, reads the checksum-verified private object, and invokes the existing OpenShell or
runtime-sensor normalizer. Ingest remains tenant-scoped and preserves the source locator, batch
digest, sensor/key version, schema version, sequence interval, observed interval, and server
receipt time.

REG-004 implements this boundary with one atomic generation-fenced publication transaction,
receipt-stable identities and links, preflight-bounded hostile-ZIP and undeclared-file rejection,
paced durable retries, a separately leased idempotent object-cleanup worker, and a one-minute
redispatch reconciler. The operational contract and failure states are documented in
[runtime evidence normalization and cleanup](../development/runtime-evidence-normalization.md).

REG-005 atomically creates one exact evaluation intent when REG-004 publishes normalized evidence.
The evaluation worker resolves the tenant and receipt from its durable UUID, evaluates deterministic
detections before dependent issues, and commits their conclusions, evidence links, coverage, job
completion, and normalization-result projection in one fenced PostgreSQL transaction. Dispatch is
at least once; unique work-item identity and idempotent correlation keys provide effectively-once
committed conclusions. Failure, timeout, retry, stale lease, and worker replacement use one attempt
per invocation, durable exponential backoff, and fenced publication.

The reviewed behavioral reasoner remains optional and may create a review candidate only.
Unconfigured, unavailable, inconclusive, abstained, and failed outcomes remain explicit incomplete
coverage. Each automatic behavior job is linked to its exact source evaluation; if an older job
occupies the rolling-deployment-compatible tenant slot, the new evaluation remains durably pending
until the reconciler creates its successor. Deterministic publication never waits for inference,
and model-only output cannot establish evidence or authorize response. The authenticated server
sensor UUID replaces the
sender-declared manifest sensor identity in every canonical scope, asset, and activity entity.
Publication verifies the receipt-derived run and provenance before writing, and current snapshots
advance monotonically by server receipt time plus receipt ID, so reverse worker completion cannot
regress or revive inventory or finding state. A terminal normalization failure retains the receipt
and incomplete coverage while deleting the transient payload.

### Persistence contract

The implementation uses a new numbered migration rather than modifying an applied migration. It
introduces tenant-scoped records for:

- enrollment intent, one-time token digest, environment and allowed contracts;
- sensor identity, lifecycle, epoch, expected cadence, and exact workload binding when present;
- versioned public verification keys, rotation, revocation, and audit metadata;
- replay nonce, upload intent, immutable receipt, digest, sequence interval, and source/server
  time;
- contiguous checkpoint, gaps, loss receipts, contradictions, duplicates, and clock state; and
- normalization job, attempt, fenced lease, bounded result/error metadata, and evaluation state;
- one evaluation job bound to the exact tenant/normalization/receipt triple, with a separate lease,
  due time, semantic coverage, behavioral state, and bounded result/error metadata; and
- optional behavioral jobs bound back to their exact source evaluation, with paced retries and
  explicit reasoner outcome state.

Composite tenant foreign keys defend every tenant-owned relationship. Runtime queries support
pooled connections; the migration runs explicitly with the direct DSN under the repository's
PostgreSQL advisory lock. No hosted container runs migrations at startup.

### Bounds, privacy, and operational truth

Server-side configuration sets supported schema versions, compressed and expanded byte limits,
record count, field length, archive member/path rules, initiation and acceptance rates, concurrent
intents, nonce lifetime, clock skew, lease, retry, and retention limits. Rate and concurrency
state is durable or enforced by shared infrastructure; it is not a process-local counter or lock.
Decompression and archive parsing defend against path escape, links, duplicate names/keys, and
compression bombs before normalization.

The initial persistence boundary atomically limits each sensor to 120 newly created upload intents,
120 newly accepted receipts, and 524,288,000 accepted bytes per UTC minute. Exact replays do not
consume another bucket entry. Rate windows have a globally indexed, bounded purge primitive whose
default 24-hour retention cannot remove the current or near-current bucket. Staging upload expiry
uses a partial `(expires_at, id)` index and queues object deletion exactly once.

The allowlist excludes prompts, responses, chain of thought, tool arguments/results, command
arguments, environment variables, headers, URLs, packet bodies, credentials, tokens, and private
keys. OpenShell policy and prover evidence is retained only through its reviewed bounded fields
and full provenance. Runtime-sensor evidence remains metadata-only under ADR 0043. Validation
errors contain bounded codes, schema version, and field paths; they never echo rejected values.
Operational logs contain structured tenant, sensor, receipt, and job identifiers but no token,
signature, nonce, object key, presigned URL, authorization header, DSN, or payload.

The health API reports expected/enrolled/reporting state, last initiated/accepted/normalized time,
lag, highest contiguous sequence, unresolved gaps, loss, duplicate and contradiction counts,
schema support, clock skew, tamper/authentication failures, evaluation lag, disable/revocation, and
teardown. Source health, rule applicability, and detections remain separate. Silence, stale data,
unsupported schema, or a failed worker never appears as safe.

REG-006 implements that read boundary as a tenant-scoped snapshot derived from durable enrollment,
sensor, checkpoint, receipt, order-event, normalization, and evaluation records. Freshness uses two
declared reporting periods with a five-minute minimum. A source timestamp more than five minutes
ahead of server receipt records an immutable clock-skew event; delayed evidence remains visible as
lag rather than being mislabeled as skew. See the
[runtime sensor health contract](../development/runtime-sensor-health.md).

### Threat model

| Threat | Required control and observable outcome |
| --- | --- |
| Sensor attempts cross-tenant write | Tenant comes only from consumed enrollment or active key; composite tenant keys reject mismatches |
| Sensor spoofs or embeds data in manifest identity | Canonical sensor identity and scope come only from the authenticated server sensor UUID; sender `sensor.uid` is discarded |
| Enrollment token is replayed | Atomic single use fails without revealing token or tenant existence |
| Signed request is replayed or modified | Durable nonce uniqueness, timestamp window, and canonical signature fail; auth health records a bounded failure |
| Sensor from preview targets production | Environment is signed and bound at enrollment; wrong-environment use fails before upload |
| Payload is replaced after initiation | Checksum-bound PUT plus storage HEAD verification fails completion |
| Sequence is duplicated or forked | Exact digest is idempotent; divergent digest becomes contradiction rather than last-write-wins |
| Sensor drops data or overruns its buffer | Gap or signed loss receipt makes coverage incomplete and remains in history |
| Sensor lies about time | Server receipt time controls freshness; client skew is evidence and a health state |
| Oversized or hostile archive exhausts service | Preflight and expanded bounds, safe parsing, bounded records, and durable/shared rate control reject it |
| API or worker dies after acceptance | Receipt and leased job survive; fenced retry resumes from durable identifiers |
| Worker is dispatched twice | Idempotent normalization/evaluation keys and fenced attempts prevent duplicate conclusions |
| Older worker completes after a newer receipt | Coverage high-watermarks and monotonic finding upserts preserve observations without regressing current state |
| Rejected content leaks through errors/logs | Bounded codes and field paths only; raw rejected payload is deleted and not persisted |
| Revoked sensor continues sending | Revocation is checked on every signed transition and blocks future ingestion while preserving history |

## Acceptance requirements

The vertical slice is not accepted from unit mocks, a healthy sensor badge, or one successful
upload. It requires PostgreSQL and hosted evidence for:

- invalid, expired, used, wrong-environment, and revoked enrollment/key identity;
- missing tenant resolution, organization switching for human administration, and cross-tenant
  enrollment/use attempts;
- administrator-only enrollment mutation and member read behavior;
- signature, nonce, digest, size, rate, record, field, archive, and schema-version bounds;
- in-order, out-of-order, duplicate, divergent duplicate, gap, loss, late, and skewed delivery;
- acceptance followed by API replacement, worker replacement, retry, timeout, failure, and stale
  lease recovery;
- exactly-once normalized evidence and evaluation despite duplicate dispatch;
- disable, key rotation, revocation, teardown, payload deletion, and evidence retention;
- pooled runtime queries and advisory-locked direct-DSN migration; and
- one isolated Eiger execution where OpenShell and independent process/network evidence link to
  the same exact workload or remain explicitly unresolved with honest coverage.

Production acceptance records the exact merged SHA, protected workflow, environment, tenant,
sensor and receipt identifiers, sequence/coverage state, evidence/activity/detection identifiers,
latency, payload cleanup, and proof that no Anna, customer credential, or customer destination was
reachable.

## Consequences

- Continuous runtime evidence gains a tenant-isolated, replay-resistant, restart-safe path without
  exposing PostgreSQL or Modal directly to the browser or sensor.
- A public-at-middleware sensor route remains authenticated by a narrower cryptographic protocol,
  while people and administration remain Clerk protected.
- Two-phase object delivery adds protocol and cleanup complexity but avoids API memory pressure
  and preserves an immutable checksum before asynchronous work.
- Exact ordering, loss, contradiction, and clock state make coverage operationally meaningful
  instead of treating missing telemetry as no detections.
- Ed25519 enrollment avoids retaining per-tenant sensor secrets in Neon or Modal Secrets, at the
  cost of key lifecycle and canonical-signature interoperability work.
- REG-002 through REG-009 must implement and prove this contract incrementally; this ADR alone is
  not a shipped runtime receiver.
