# ADR 0044: Behavioral AIDR is an anomaly-gated policy reasoner, not an autonomous judge

## Status

Accepted.

## Context

Deterministic rules are strong when the unsafe boundary is explicit, but agents can deviate through
novel sequences that no single event proves: repeated denials followed by another path, retrieval
followed by a privileged mutation, a newly credentialed destination, or disagreement between an
agent trace and independent process/network evidence. A language model can reason over these
combinations, but model output is nondeterministic and cannot become evidence merely because it is
confident.

Denali already separates immutable observations, exact inventory identity, collection coverage,
detections, issues, and response approval. Behavioral reasoning must preserve those boundaries and
the hosted multi-tenant runtime contract.

## Decision

### Hybrid evaluation pipeline

Denali evaluates bounded execution windows through four stages:

1. Exact, tenant-scoped activity and asset references are loaded from PostgreSQL.
2. Deterministic feature extraction computes an anomaly score and independent signal families.
3. Only selected windows are sent to a policy reasoner as an allowlisted metadata projection.
4. A model verdict becomes a `behavioral_candidate` only when deterministic score, signal
   diversity, evidence quality, and the reasoner verdict all meet the candidate threshold.

The deterministic anomaly gate includes sequence, identity, policy, governance, impact, process,
network, and telemetry-integrity signals. It is deliberately high recall. The reasoner applies a
written policy and must return `allowed`, `suspicious`, `violation`, or `inconclusive` through a
strict JSON schema. Missing or malformed output becomes `inconclusive`; it never becomes clean.
Reason codes must also be a subset of the deterministic signals supplied for that window; a
well-formed but unsupported model claim is rejected. Each job reasons over at most ten selected
windows, so inference time remains below the durable worker lease even at the configured timeout.

The first production reasoner is OpenAI `gpt-oss-safeguard-20b`, pinned to reviewed model revision
`8a11e17b25c973a24099d4016bf2e17dd7ec1574`. It was selected because it is an Apache-2.0 open-weight
model designed for custom policy classification, supports the Harmony chat format, and fits the
latency/cost envelope of anomaly-gated online review. The 120B model may be used offline as an
adjudicator or teacher but is not the online default. Cyber-specialized models remain shadow
benchmarks until their commercial license, calibration, and incremental accuracy are accepted.

### Evidence and decision semantics

- Deterministic rule proof remains a confirmed detection conclusion.
- Model-assisted output is explicitly a review candidate, not a confirmed incident.
- The model cannot manufacture an asset, activity, identity, policy, or source relationship.
- Missing identity, insufficient event context, unavailable baselines, telemetry loss, and sensor
  absence are retained as missing evidence.
- Destination novelty without an actual retained baseline cannot independently create a candidate.
- Confidence is computed from Denali's evidence calibration, never copied from model
  self-reported confidence.
- Model-only output cannot autonomously disable an agent, revoke access, block a model, rotate an
  identity, or execute any provider mutation. Existing independent approval remains mandatory.

### Privacy boundary

The reasoner receives only normalized metadata: activity category/outcome, coarse operation class,
provider class, relative timing, asset kind/governance state, deterministic signals, evidence
quality, and missing-evidence codes. Denali does not send or persist prompts, responses, tool
arguments, URLs, headers, command arguments, environment variables, credentials, raw source
payloads, customer names, or source identifiers. Destinations used for novelty are hashed before
they cross the reasoner boundary.

Denali stores the model name and pinned revision, policy and input digests, bounded verdict,
reason codes, missing-evidence codes, concise final rationale, anomaly signals, and exact source
links. It does not retain chain-of-thought.

### Durable hosted execution

An authenticated organization administrator creates a tenant-scoped PostgreSQL job. The API sends
only its UUID to a Modal worker. The worker claims a lease, loads the server-resolved tenant, runs
bounded reasoning, and atomically persists append-only evaluations and linked candidates. The
claimed attempt number fences completion and failure writes after a stale lease is reclaimed.
Duplicate delivery, API replacement, worker failure, stale leases, retries, and terminal failure
follow the existing durable-worker contract. Members can read status and results but cannot start
an evaluation.

The inference server runs inside a private Modal GPU class using vLLM on an H100 and scales to
zero. vLLM binds only to container-local `127.0.0.1`; a random per-container token protects that
loopback server. The durable worker invokes a typed Modal method, so no reasoner URL or proxy
credential exists. The class mounts the same core/provider Secret graph as other hosted functions,
while Vercel receives no model endpoint or token.

## Consequences

- Denali can detect novel multi-event deviations without pretending the model is a sensor or a
  source of truth.
- Every behavioral candidate is reproducible from exact evidence references plus pinned model,
  policy, and canonical-input digests.
- Reasoner outages degrade visibly to inconclusive coverage rather than hiding risk or blocking
  deterministic detections.
- Model cold starts and GPU inference add latency and cost only for anomaly-gated windows.
- Production enablement requires the protected exact-main deployment and live attack-replay
  acceptance after merge; a feature branch or Vercel preview cannot enable production reasoning.

## References

- [OpenAI gpt-oss-safeguard guide](https://developers.openai.com/cookbook/articles/gpt-oss-safeguard-guide)
- [OpenAI gpt-oss-safeguard-20b model card](https://huggingface.co/openai/gpt-oss-safeguard-20b)
- [Modal gpt-oss inference with vLLM](https://modal.com/docs/examples/gpt_oss_inference)
