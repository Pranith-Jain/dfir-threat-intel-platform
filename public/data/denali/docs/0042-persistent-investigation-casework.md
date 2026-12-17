# ADR 0042: Persistent investigation casework remains evidence-linked and non-executing

## Status

Accepted for implementation on 2026-12-08. This decision builds on the runtime evidence and
detection boundaries in ADRs 0035, 0036, 0039, and 0040. It does not change their provider
collection, evaluation, or response-approval semantics.

## Context

Denali can explain a runtime detection and record a manual response proposal, but an analyst also
needs durable casework between those two points: ownership, triage state, priority, related
detections, and a reviewable history. A detection is an evidence-backed product conclusion. An
issue is a deterministic cross-signal conclusion. Neither is an analyst-authored incident record,
and overloading either one would erase that distinction.

Casework must survive browser and API-container replacement, remain scoped to the active Clerk
Organization's Denali tenant UUID, and avoid implying that an incident occurred merely because an
analyst opened an investigation.

## Decision

Denali stores a separate `runtime_investigation` record with one immutable primary detection,
bounded title and summary, triage status, priority, creator, optional owner, and monotonically
increasing version. A database partial unique index permits at most one non-closed investigation
for a primary detection. Closing a case permits a later, separately audited follow-up case if new
evidence warrants it.

Supporting detections are exact tenant-bound foreign-key links, not copied or inferred evidence.
Each case may link at most 50 supporting detections. The case detail returns the primary and
supporting detection projections and the latest 200 audit events; it explicitly reports when the
event history is truncated. Full detection evidence remains owned by the detection detail API.

Every mutation is synchronous PostgreSQL work and commits the case update and event in one
transaction. Updates and supporting-detection links require `expected_version`; stale writers
receive a conflict and must reload. This is ordinary bounded CRUD, not background work, so it does
not introduce a Modal worker or `BackgroundTasks` path.

`runtime_investigation_event` is append-only at the database boundary. Events record state,
priority, ownership, linked detection IDs, and which content fields changed. They deliberately do
not duplicate analyst-authored title or summary text. The case table remains the durable current
view.

The authenticated browser API provides:

- `GET /v1/investigations/summary`
- `GET` and `POST /v1/investigations`
- `GET` and `PATCH /v1/investigations/{investigation_id}`
- `POST /v1/investigations/{investigation_id}/detections`

Members may read. Organization admins may create or mutate. The API resolves the tenant from the
verified Clerk session and never accepts a tenant or Organization identifier in a case body,
query, or route. Assignment is intentionally limited to self-assign or unassign; a browser cannot
assert another Clerk identity.

The browser presents casework as a dedicated `/investigations` queue plus a refresh-safe case
drawer. An analyst can start or resume the active case from a detection's Investigation tab,
filter the queue by triage and ownership, update bounded case fields, self-assign or unassign,
link an existing tenant-owned detection, and review append-only history. A stale version reloads
the current case before the analyst may retry, rather than silently overwriting another change.
Member sessions receive the same read projection without mutation controls; the API remains the
authoritative role boundary. The detection workbench resolves its active case through an exact
`primary_detection_id` list filter that remains scoped by the server-resolved tenant; it does not
scan a bounded page and risk missing a case in a large workspace.

Opening or updating an investigation does not mutate detection state, convert the case into an
incident, approve a response, execute a provider action, or strengthen incomplete evidence.
Response proposals retain their separate exact-target and independent-approval contract.

## External capability boundary

The browser client receives typed methods for all six route/method operations. Casework is not
added to the shared CLI/MCP gateway in this release. A later external capability requires a
separate review for idempotent mutations, bounded free-text handling, exact scopes, audit, and
public projections. Existing detection, issue, activity, response, and inventory capabilities are
unchanged.

## Consequences

- Analysts can preserve ownership and chronology across sessions without changing evidence.
- Concurrent edits fail visibly instead of silently losing another analyst's work.
- Tenant isolation is enforced in every query and by composite case/detection foreign keys.
- Audit history is durable and append-only, while analyst free text is not multiplied into it.
- The case queue composes with the existing detection workbench without copying evidence or
  weakening the distinction between a detection, case, incident, and response.
- Migration `032_runtime_investigations.sql` must run explicitly before the hosted API uses these
  routes. No new environment variable or secret is required.
