# ADR 0001: Recoverable execution and the road to v1.0

Status: accepted (2026-12-22). Decisions confirmed by the owner: execution moves
to a background worker; the governed target database and the gateway store are
both MySQL (8.4 LTS baseline). PostgreSQL SQL inspection is out of scope.

This document is the contract for the upgrade. When code and this document
disagree, one of them is a bug: fix it or amend this file in the same change.

## 1. Invariants (never break these)

1. **At most one effect.** While an idempotency slot is held, the action is
   never sent downstream again.
2. **No permit, no execution.** A permit is an `allow` decision or every
   required approval of the current round.
3. **Re-verify before executing.** Facts are re-fetched and policy re-evaluated
   between claiming an action and committing `EXECUTING`.
4. **No orphan states.** Every non-final state has a deadline and an owner that
   acts when it passes.
5. **Never resend on an unknown result.** Only read-only queries or a manual
   resolution with evidence may leave `UNKNOWN`.
6. **State and audit commit together.** If the audit row cannot be written the
   state does not change.
7. **Unsure means no.** Parse errors, missing fields, timeouts and unknown
   versions never allow.
8. **Requesters do not review themselves.** Unreadable restriction data counts
   as "forbidden".

## 2. Package boundaries

Existing package names stay; boundaries are enforced by an architecture test
(`internal/archtest`) that runs `go list -deps`:

- core: `staging`, `envelope`, `policy`, `redact`, `audit`, `facts`,
  `executor`, `ports`, `firewall`, `worker`. Core must not import
  `storage/*`, `api`, `mcp`, `webui`, `demobackend` or `cmd/*`.
- `internal/ports` owns every persistence type and error that is currently
  declared in `internal/storage/mysql` (inputs, results, `ErrConflict`,
  `ErrNotFound`, ...). `mysql` and `memory` implement `ports.Store`; `mysql`
  may keep type aliases for one release.
- `internal/storage/storetest` holds one contract suite executed against both
  stores. A behaviour that is not in the suite is not guaranteed.

## 3. State machine

State names do not change. `APPROVED` now means "permitted, waiting for a
worker". New legal transitions:

| From | To | When |
| --- | --- | --- |
| CREATED | APPROVED | policy allowed the action |
| RECHECKING | APPROVED | recheck lease expired; nothing was sent |
| APPROVED | REJECTED | caller cancelled |
| UNKNOWN | SUCCEEDED / FAILED | the system holds query or late-response evidence |

`CREATED -> EXECUTING` is removed once the worker exists. Automatic `UNKNOWN`
exits use a dedicated validator (`ValidateReconciliation`) that requires a
non-empty evidence reference; the ordinary `ValidateTransition` keeps rejecting
them.

New failure class `NOT_APPLIED` (state `FAILED`) releases the idempotency slot.
`MANUAL_RECONCILED` still does not.

Deadlines and owners:

| State | Deadline | Owner |
| --- | --- | --- |
| PENDING_APPROVAL | `expires_at` (approval TTL) | sweeper -> EXPIRED |
| APPROVED | `expires_at` = permit time + execution window (default 5m) | worker claims; sweeper -> EXPIRED |
| RECHECKING | `lease_until` (default 30s) | sweeper -> APPROVED; after 5 claims -> QUARANTINED `RECHECK_ATTEMPTS_EXHAUSTED` |
| EXECUTING | `lease_until` = executor timeout + 20s | sweeper -> UNKNOWN `EXECUTION_LEASE_EXPIRED` |
| UNKNOWN | `next_run_at`, backoff 30s 1m 2m 5m then 10m, max 10 queries | reconciler; then manual |
| QUARANTINED | none automatic | reviewer who is not the requester |

An approval stays valid while its action waits inside the execution window: a
grant must not expire merely because the action was queued.

## 4. Execution protocol

1. `Submit` validates, evaluates and commits. It never calls the executor.
2. A worker claims `APPROVED` rows (`FOR UPDATE SKIP LOCKED`), setting
   `RECHECKING`, `lease_owner`, `lease_until`, `claim_count + 1`.
3. It re-fetches facts, re-evaluates, and commits `EXECUTING` together with an
   `execution_attempts` row (attempt id, `credential_expires_at`), the audit
   event and a new lease.
4. Pre-send guard: if the credential would already be expired, commit
   `FAILED/PRE_EXECUTION` and send nothing.
5. The downstream call uses a context detached from any HTTP request, bounded
   by the executor timeout. Redirects are never followed.
6. The result is written with CAS on `(state, version, action_hash,
   policy_version)` using its own detached timeout and a few retries on
   transient database errors.
7. If the CAS loses (the sweeper already moved the row to `UNKNOWN`), the late
   result is stored on the attempt row and audited as `action.late_result`. A
   definite late result (succeeded / rejected) is valid evidence for
   reconciliation. It never overwrites any other state.

Safety comes from the version CAS, not from clocks. Leases only decide who may
try next.

Execution mode is `inline` (process synchronously inside `Submit`, for the demo,
WASM and unit tests; still through the same claim/recheck/execute functions) or
`queued` (`serve`). `serve --role=api|worker|all` (default `all`).

### Reconciliation

`executor.Querier` is an optional interface:
`Query(ctx, QueryRequest) (QueryResult, error)` with results `APPLIED`,
`NOT_APPLIED`, `REJECTED`, `IN_PROGRESS`, `INDETERMINATE`. Errors, unknown
values and malformed bodies are `INDETERMINATE`.

- `APPLIED` -> `SUCCEEDED`. `REJECTED` -> `FAILED/DOWNSTREAM_REJECTED`.
- `NOT_APPLIED` -> `FAILED/NOT_APPLIED` only if the executor is configured with
  `verifies_credential: true` **and** now > `credential_expires_at` + 30s skew.
  Otherwise keep waiting, then go manual: the original request may still land.
- `IN_PROGRESS` / `INDETERMINATE` -> back off. When the budget is exhausted,
  clear `next_run_at` and emit `action.reconcile_exhausted`.

HTTP `exec/v2`: `POST {query_endpoint}` with
`{"protocol":"exec/v2","tenant_id","action_id","attempt_id","idempotency_key","action_hash"}`
and a credential whose scope is marked `"purpose":"query"`; response
`{"protocol":"exec/v2","idempotency_key":"<echo>","result":"APPLIED|...","detail":{}}`.
A query credential must never authorize a write; a missing or mismatched echo is
`INDETERMINATE`.

## 5. Idempotency and replay

Inside the slot lock, when the slot is held:

- same `action_hash` and same actor -> **replay**: no new row, no fact fetch, no
  counter or usage change. Return the original intent with `replayed: true`.
- anything else -> the request is recorded as `REJECTED` (existing v1
  behaviour) and `Submission.IdempotencyConflict` is set. v2 answers
  `409 IDEMPOTENCY_CONFLICT` without revealing the holder.

Changing the idempotency secret, key arguments or scope can make an already
executed action look new. Section 11 defines the only supported rotation.

## 6. Data model

Migration 005 (v0.4). Must be idempotent like 002-004, additive, and leave a
v0.3.x binary able to run against the result:

- `action_intents`: `approval_rules JSON NULL`, `approval_round INT UNSIGNED NOT
  NULL DEFAULT 1`, `reservations JSON NULL`, `lease_owner`, `lease_until`,
  `next_run_at`, `claim_count INT UNSIGNED NOT NULL DEFAULT 0`,
  `reconcile_count INT UNSIGNED NOT NULL DEFAULT 0`; indexes `(state,
  next_run_at)` and `(state, lease_until)`; `failure_class` check gains
  `NOT_APPLIED`.
- `approval_grants`: `round INT UNSIGNED NOT NULL DEFAULT 1` added to the
  primary key.
- `idempotency_slots`: `key_id VARCHAR(32) NULL`.
- `execution_attempts` PK `(tenant_id, attempt_id)`: action_id, worker_id,
  created_at, sent_at, credential_expires_at, finished_at, outcome,
  outcome_detail, late, query_count, last_query_at, last_query_result.
- `audit_events` PK `(tenant_id, action_id, seq)`: event_id unique, event_type,
  occurred_at, `payload MEDIUMTEXT` (canonical JSON; the JSON column type
  reorders keys and would break the hash), prev_hash, event_hash,
  format_version. Index `(tenant_id, occurred_at)`.
- `outbox_events` PK `event_id`: tenant_id, action_id, kind, payload, next_at,
  attempts, delivered_at, dead_at, last_error, created_at.

Migration 006 (v0.5): `usage_ledger` PK `(tenant_id, tool_name, limit_name,
principal, window_start)`: reserved, settled, updated_at.

Migration 007 (v0.6): `action_bundles`, `bundle_activations`,
`bundle_shadow_stats`, `audit_anchors`.

`approval_rules` holds only routing constraints and is stored without
redaction: `{"routes":{"finance":{"disallow_self_approval":true}},
"distinct_approvers":true,"quarantine_rule_ids":["..."]}`. When a
pre-005 row has no `approval_rules`, fall back to `result_payload`, and treat
anything unreadable as forbidden.

Every mutating store call accepts `ports.Effects` (audit events, outbox events,
attempt changes, usage changes) built from the post-update intent and commits it
in the same transaction. Lock order is fixed: idempotency slot(s) in key order ->
usage rows in primary-key order -> intent row -> append-only tables.

Migrations take a MySQL named lock (`GET_LOCK`), and checksums are computed over
LF-normalized content. A recorded checksum also matches if it equals the hash of
the raw bytes or of the CRLF form, so databases first migrated from a Windows
checkout keep starting.

## 7. Audit

Events of one action form a chain: `event_hash = SHA-256(format_version ||
prev_hash || canonical payload)`; `seq` starts at 1 and `prev_hash` of the first
event is 64 zeros. Chains are per action, not per tenant, to avoid serializing a
whole tenant on one row. The JSONL file becomes an optional best-effort mirror;
the console reads from the store. `action-firewall audit verify` recomputes
chains and anchors.

From v0.6 an hourly job writes a root hash over the chain heads of the previous
hour to `audit_anchors` and to an `AnchorSink` (append-only directory intended
for a WORM mount, or a signed webhook), so deleting an entire chain is detected.

## 8. Outbox, webhooks, notifications

Approval hook, result hook and channel messages are written to the outbox in the
state transaction and delivered at least once with exponential backoff (5s to
15m, max 12 attempts, then `dead_at` plus an audit event). Approval tokens are
never stored: they are issued at delivery time. Webhooks are signed:
`X-AF-Event-Id`, `X-AF-Timestamp`, `X-AF-Signature: v1=<hex
HMAC-SHA256(timestamp + "." + body)>`. Receivers must deduplicate by event id.

Config: `ACTION_FIREWALL_APPROVAL_WEBHOOK_URL`,
`ACTION_FIREWALL_RESULT_WEBHOOK_URL`, `ACTION_FIREWALL_WEBHOOK_SECRET`
(32+ bytes, required when a URL is set).

## 9. HTTP and MCP surface

| Endpoint | Behaviour |
| --- | --- |
| `POST /v1/actions/submit` | response shape unchanged plus `replayed`; waits up to `ACTION_FIREWALL_SYNC_WAIT` (default 30s) for a settled state |
| `POST /v2/actions` | 202 after commit; `Prefer: wait=N` (max 30) waits; 200 if settled |
| `GET /v2/actions/{id}` | caller's own actions only (tenant + actor); otherwise 404 |
| `POST /v2/actions/{id}/cancel` | PENDING_APPROVAL / APPROVED -> REJECTED `CALLER_CANCELLED`; otherwise 409. Quarantined actions cannot be cancelled |
| `/mcp` tool `get_action_status` | same visibility as the GET; the name is reserved and may not be registered as an action |

v2 body: `{"action_id","state","decision","reason_code","replayed","terminal",
"approval_routes","expires_at","result","failure_class","created_at","updated_at"}`.

A client disconnect only stops the waiting. Internal failures (store, audit) are
`503 {"error":"temporarily_unavailable","trace_id"}` and logged with the same
trace id; validation failures stay 400 with a specific safe code. Raw errors are
never returned.

Self-approval: policy-controlled in legacy single-policy mode; forbidden by
default for bundles (`approval.allow_self_approval: true` opts out). Releasing a
quarantine is always forbidden for the requester. `distinct_approvers` requires a
different person per route within a round. An approver id is compared with actor
and subject ids, trimmed and case-insensitively.

## 10. Bundles (v0.5)

`serve --actions-dir DIR` loads `DIR/*/bundle.yaml`:

```yaml
apiVersion: actionfirewall/v1
kind: ActionBundle
tool: { name: refund_order, version: "2" }
definition: definition.yaml
policy: policy.yaml
access: { tenants: [tenant_commerce], callers: [support-agent] }
facts: { protocol: facts/v2, endpoint: "https://...", token_env: ORDERS_FACT_TOKEN, max_age: 30s, send_arguments: [amount, currency] }
executor: { protocol: exec/v2, endpoint: "https://...", query_endpoint: "https://...", timeout: 10s, verifies_credential: true }
inspect: { kind: sql/mysql, argument: sql, allow_statements: [SELECT, UPDATE] }
limits:
  - { name: actor_day_amount, dimension: actor, window: day, sum: arguments.amount, timezone: Asia/Shanghai }
approval: { ttl: 30m, distinct_approvers: true, escalate_after: 15m }
```

- Strict decoding; unknown keys, duplicate tools, paths escaping the bundle
  directory, missing token env vars and invalid zones are startup errors.
- `access` is deny-by-default: `tenants` and `callers` are required, `"*"` is
  explicit. A caller is the agent id when present, otherwise the actor id. MCP
  lists only permitted tools.
- `facts/v2` sends `protocol`, `action_hash`, `tool` and the listed arguments;
  the response must echo `protocol` and `action_hash`. v1 stays byte-identical.
- `limits`: `usage["name"]` in CEL is reserved + settled for the window,
  excluding the action itself. `sum` is an integer argument or omitted for a
  count; dimensions are actor, subject, target, tenant; windows are hour and day.
  Reserve in the submit transaction when the slot is claimed; settle on
  SUCCEEDED; release exactly when the idempotency slot is released; keep the
  reservation while UNKNOWN. Counters take a per-principal lock row so concurrent
  submits cannot both read a stale count.
- `inspect` exposes `inspect.*` to CEL (`statement`, `statement_count`,
  `has_where`, `where_is_constant`, `has_subquery`, `has_limit`, `locks_rows`,
  `writes_file`, `calls_functions`, `tables`). Failure or a statement outside
  `allow_statements` denies. The TiDB parser (`pkg/parser`, pure Go) is compiled
  for native builds only; the parser object is pooled, never shared.
- Policy version = `v2-` + SHA-256 over the canonical JSON of the decoded policy
  and definition. Formatting and line endings no longer change it.

## 11. Governance (v0.6)

- Policy lifecycle `DRAFT -> VALIDATED -> SHADOW -> APPROVED -> ACTIVE ->
  RETIRED` stored in `action_bundles`; activation history in
  `bundle_activations`. Only the **policy text** is publishable from the console.
  Endpoints, credentials, access lists and idempotency settings stay in
  deployed files.
- Validation replays stored intents with their fact snapshots, reporting
  loosened (`deny/approve -> allow`) and tightened changes separately plus the
  number of rows skipped because of redaction. Every loosened change must be
  acknowledged. Approval needs a different person than the author.
- Replicas pick up activations by polling (5s) and swap engines atomically.
- When a policy version changes, waiting actions are re-evaluated under the new
  version: deny closes, allow proceeds, approve starts `round + 1` with new
  tokens. Grants from an older round or version never count.
- OIDC for callers and approvers (issuer, audience, JWKS cache, RS256/ES256,
  `exp`/`nbf`, claim mapping, optional required `amr`), alongside static tokens.
- Secret rotation: every HMAC secret accepts a current and a previous value with
  a key id. Submissions lock and check the previous-key slot and the
  current-key slot, in key order, in one transaction. Any hit is a duplicate.
- `/metrics` (Prometheus text, separate listener), escalation at
  `escalate_after`, reassignment of a route to a named approver, time-boxed
  delegation.

## 12. Compatibility rules

| Contract | May change in place | Needs a new major |
| --- | --- | --- |
| REST / MCP | new response fields, new endpoints | meaning, removal, defaults |
| facts / exec protocol | nothing | any field change |
| bundle format | new optional keys that keep behaviour | defaults, renames |
| idempotency fields and scope | nothing | anything |
| database | new tables, nullable columns | expand / migrate / contract over three releases |
| audit events | new types and fields | hash rules (bump `format_version`) |

## 13. Working rules for this upgrade

- Write the failing test first. Never weaken or delete a test to get green; when
  behaviour changes on purpose, update the test and name the section above.
- `CGO_ENABLED=0`, Go 1.25 language level, `GOOS=js GOARCH=wasm` build of
  `cmd/action-firewall` must keep working. New dependencies need a reason here.
- LF line endings, `gofmt`, `go vet`. English comments, only where the reason is
  not obvious from the code.
