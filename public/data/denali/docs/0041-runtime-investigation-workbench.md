# ADR 0041: Runtime investigations preserve authority, provenance, and human control

## Status

Accepted.

## Context

Runtime detections now join provider observations, exact inventory identities, OpenShell policy
evidence, and rule-specific coverage. Analysts need one decision surface that explains what happened,
which identities were involved, what the detector was authorized to conclude, and what remains
unknown. A conventional alert drawer can obscure incomplete evaluation, flatten evidence into a
confidence score, or make a proposed response look executed.

## Decision

Denali adds an Investigation view to each runtime detection. The view composes already-authorized,
tenant-scoped detection detail and the matching rule-evaluation record in the browser. It does not
add a persistence model, API route, provider read, background job, or provider mutation.

The view keeps five concepts separate:

1. **Rule authority** is the rule evaluation state: `complete`, `partial`, `failed`,
   `not_supported`, or `unknown`. Confidence does not override an incomplete authority state.
2. **Exact identity** comes only from the detection's persisted inventory links and natural keys.
   A runtime name or free-form field never becomes an asset in the workbench.
3. **Chronology** orders immutable contributing activity, first observation, rule evaluation, and
   response-review records by their retained timestamps. It does not infer unrecorded steps.
4. **Interpretation limits** explicitly list missing evaluation, incomplete candidates, absent
   runtime links, and unresolved inventory identity. Even complete coverage retains a human-review
   caveat.
5. **Response state** records a proposal and separate approval only. Execution remains manual and
   Denali does not imply that a provider action occurred.

## Investigation packet

An authenticated user who can read the detection can download a client-generated JSON packet from
the already-fetched data. The packet has the marker `denali.runtime-investigation.v1` and includes:

- the bounded detection narrative and timestamps;
- rule authority and incomplete-candidate count;
- exact activity provenance, trace/session identifiers, and evidence locators;
- exact asset natural keys, assertion class, confidence, and evidence locators;
- bounded response status and manual-execution boundary; and
- an ordered chronology plus explicit constraints.

The export is an allowlist, not a serialization of API objects. It excludes raw evidence payloads,
arbitrary detection/activity/asset attributes, response justification and review notes, and
requesting/reviewing user identifiers. These exclusions reduce accidental disclosure and keep the
packet focused on reproducible provenance. The packet is not a new Platform capability or a stable
machine-ingestion contract; automation continues to use the existing bounded detection reads.

## Consequences

- Analysts can distinguish a positive detection from the authority and completeness of its rule
  evaluation without visiting separate screens.
- Investigation handoff preserves exact identifiers and source locators while avoiding raw source
  payloads and actor data.
- The workbench cannot manufacture safety, malicious intent, or executed remediation.
- Future automated response requires a separate reviewed durable workflow, provider-write
  contract, authorization boundary, and audit design.
