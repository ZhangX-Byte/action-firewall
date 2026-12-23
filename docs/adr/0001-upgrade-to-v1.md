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

- core: `staging`, `envelope`, `policy`, `inspect`, `redact`, `audit`, `facts`,
  `executor`, `ports`, `firewall`, `worker`, `bundle`. Core must not import
  `storage/*`, `api`, `mcp`, `webui`, `demobackend` or `cmd/*`.
- `internal/ports` owns every persistence type and error that is currently
  declared in `internal/storage/mysql` (inputs, results, `ErrConflict`,
  `ErrNotFound`, ...). `mysql` and `memory` implement `ports.Store`.
- `internal/storage/storetest` holds one contract suite executed against both
  stores. A behaviour that is not in the suite is not guaranteed.
- `internal/storage/lifecycle` holds the one implementation of every change an
  action can go through. The stores embed it and supply only transactions and row
  operations, so their semantics cannot drift apart.
- The comments in `internal/ports` are the exact form of sections 3 to 8 for a
  store.
- `internal/firewall` holds every step an action goes through; `internal/worker`
  only decides when they run. The worker knows the service as an interface.

## 3. State machine

State names do not change. `APPROVED` now means "permitted, waiting for a
worker". New legal transitions:

| From | To | When |
| --- | --- | --- |
| CREATED | APPROVED | policy allowed the action |
| RECHECKING | APPROVED | recheck lease expired; nothing was sent |
| APPROVED | REJECTED | caller cancelled |
| QUARANTINED | APPROVED | a reviewer who is not the requester released it; replaces `QUARANTINED -> RECHECKING` |
| UNKNOWN | SUCCEEDED / FAILED | the system holds query or late-response evidence |

There is no `CREATED -> EXECUTING`: only a worker executes. Automatic `UNKNOWN`
exits use a dedicated validator (`ValidateReconciliation`) that requires a
non-empty evidence reference; the ordinary `ValidateTransition` keeps rejecting
them.

New failure class `NOT_APPLIED` (state `FAILED`) releases the idempotency slot.
`MANUAL_RECONCILED` still does not.

Deadlines and owners:

| State | Deadline | Owner |
| --- | --- | --- |
| PENDING_APPROVAL | `expires_at` (approval TTL) | sweeper -> EXPIRED `APPROVAL_EXPIRED` |
| APPROVED | `expires_at` = permit time + execution window (default 5m) | worker claims; sweeper -> EXPIRED `EXECUTION_WINDOW_EXPIRED` |
| RECHECKING | `lease_until` (default 30s) | sweeper -> APPROVED; after 5 claims -> QUARANTINED `RECHECK_ATTEMPTS_EXHAUSTED` |
| EXECUTING | `lease_until` = executor timeout + 20s | sweeper -> UNKNOWN `EXECUTION_LEASE_EXPIRED` |
| UNKNOWN | `next_run_at`, backoff 30s 1m 2m 5m then 10m, max 10 queries | reconciler; then manual |
| QUARANTINED | none automatic | reviewer who is not the requester |

A released quarantine is executed by a worker like any other action. The recheck
waives only the quarantine rules recorded for this action hash and policy
version; a deny still rejects, and a required approval moves the action to
PENDING_APPROVAL. The permit is bound to the action hash and policy version it was
given for: if the policy has changed meanwhile, the recheck ends in REJECTED with
`PERMIT_INVALIDATED` (`APPROVAL_INVALIDATED` if people approved the action,
`QUARANTINE_RELEASE_INVALIDATED` if a reviewer released it), and the caller may submit
the action again. A recheck that
could not be done, for example because the fact provider is down, never executes: it
ends in QUARANTINED with failure class `PRE_EXECUTION` and a `RECHECK_...` reason, and
a reviewer decides. What the recheck reads from the store is read up to 4 times within
3 seconds first, so a short failure of the database does not need a person.

Whenever an action (re)enters PENDING_APPROVAL it gets a fresh `expires_at` and
starts a new `approval_round`; whenever it (re)enters APPROVED it gets a fresh
execution window, except when a lease expires, which must not extend it. A new round
needs every required route again, also those granted in an earlier round: people
approved facts that no longer hold.

Counters say what happened before an action was submitted. Their values are kept in
`reservations` (`{"counters":{"actor_tool_10m":3}}`) and the recheck uses them again.
If it counted anew, a later submission would count against an earlier one, and a burst
would send the actions into quarantine that had been permitted before it. Rows without
stored counters are counted again.

`next_run_at` is the earliest time a worker may act: claim the action in
APPROVED (NULL means now, as v0.3 rows have none), query it in UNKNOWN (NULL
means that only a person can resolve it). The oldest is served first.

`claim_count` counts the claims of one permit. It returns to 0 with every fresh
permit and is kept when a lease expires. "After 5 claims" means that the lease of
the fifth claim expired.

A request that finds its action overdue does not wait for the sweeper: replay
check, approve, reject, cancel and the commit of `EXECUTING` first move the
action to EXPIRED, whatever else is wrong with the request. This concerns
PENDING_APPROVAL and APPROVED only. A running recheck past `expires_at` still holds
its slot, and a repeated submission is a replay, until its worker or the end of its
lease decides.

`serve` refuses settings that contradict this section: the credential has to live at
least 10s longer than one execution may take (`firewall.CheckTiming`), or the
downstream would refuse, or not check, a request that is still on its way; and the
execution window has to exceed the recheck lease plus one poll and one sweep, or an
action whose worker died would expire before anyone could claim it again.

`failure_class` and `failure_reason` describe the current state only. Every
change overwrites them; the history is in the audit chain.

Rows written by v0.3.x have no lease. `lease_until IS NULL` is judged by
`updated_at` plus the state's default lease, so an upgrade strands nothing.

An approval stays valid while its action waits inside the execution window: a
grant must not expire merely because the action was queued. The expiry of an
approval token therefore limits only the use of the token. A recorded grant counts
for its round, action hash and policy version (`Intent.CurrentGrants`) until the
action itself expires. Tokens carry the round; a token without one is of round 1.

## 4. Execution protocol

1. `Submit` validates, evaluates and commits. It never calls the executor.
2. A worker claims `APPROVED` rows (`FOR UPDATE SKIP LOCKED`), setting
   `RECHECKING`, `lease_owner`, `lease_until`, `claim_count + 1`.
3. It re-fetches facts, re-evaluates, and commits `EXECUTING` together with an
   `execution_attempts` row (attempt id, `credential_expires_at`), the audit
   event and a new lease.
   The transaction also checks, under the slot lock, that the action still holds
   its idempotency slot. If it does not, nothing is executed and the action ends in
   REJECTED `IDEMPOTENCY_SLOT_LOST`.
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
   reconciliation, and the same transaction resolves the `UNKNOWN` action with the
   evidence reference `late_result:<attempt_id>`. It never overwrites any other
   state. A late "not sent" is only stored: the lease had expired, so a person or
   a query decides.

Only errors that prove nothing left the process count as "not sent"
(`FAILED/PRE_EXECUTION`): credential problems, a request that cannot be built, a
deadline that passed before the call, and a failed dial (`DOWNSTREAM_UNREACHABLE`).
A dial that the deadline cuts off counts as failed. As soon as any connection
exists the result is ambiguous, even if it is one to an egress proxy or its TLS
handshake fails, so a downstream that is down behind a proxy gives `UNKNOWN`. The
default HTTP executor opens a new connection per action, because a stale
keep-alive connection would turn into a needless `UNKNOWN`.

A host that disappears during a transaction does not close its connection, and MySQL
keeps the row locks of its session. Sweeps and claims skip locked rows, so such an
action would have no owner (invariant 4). The gateway therefore sets `wait_timeout` to
60s for its sessions, unless the DSN names another value, and closes its own idle
connections after 20s. The rows of the usage ledger can be held like that too: then
the submissions of that principal, or of the whole tenant if a limit is by tenant, wait
until then. The result of an execution cannot be stored either, so that action becomes
UNKNOWN until a query, or a person if there is no query endpoint, resolves it.

Safety comes from the version CAS, not from clocks. Leases only decide who may
try next. They are never renewed: a worker that is slower than its lease loses the
next CAS. So a worker claims only what it can process at once.

One conclusion does depend on clocks: "not applied" is final only because the
credential has expired. The clocks of all gateway processes and of a downstream with
`verifies_credential` must therefore agree within the skew of 30s.

Execution mode is `inline` (process synchronously inside `Submit`, for the demo,
WASM and unit tests; still through the same claim/recheck/execute functions) or
`queued` (`serve`).

`serve --role=api|worker|all` (`ACTION_FIREWALL_ROLE`, default `all`) splits it into
processes that share only the database:

- `api` answers callers and approvers and executes nothing. Without any worker,
  actions stay APPROVED until their execution window ends.
- `worker` executes, reconciles, sweeps and delivers messages. It needs no caller or
  approver tokens and offers only `/healthz` and `/readyz`.

All processes need the same settings and secrets. Otherwise the same action gets
different idempotency keys, tokens and credentials of one process are refused by the
other, and messages are created only for the receivers that the committing process
knows. Demo mode generates missing secrets only for `all`. `/readyz` is 503 in every
role unless the database answers and has the tables of this version, so a worker that
cannot work is not ready; `/healthz` says only that the process runs.

Settings (Go durations; anything out of range is a startup error):

| Variable | Default | Range |
| --- | --- | --- |
| `ACTION_FIREWALL_EXECUTION_TIMEOUT` | 30s | 1s to 10m |
| `ACTION_FIREWALL_CREDENTIAL_TTL` | 1m | up to 30m, see section 3 |
| `ACTION_FIREWALL_EXECUTION_WINDOW` | 5m | up to 24h, see section 3 |
| `ACTION_FIREWALL_SYNC_WAIT` | 30s | 0 (answer at once) to 5m |
| `ACTION_FIREWALL_WORKER_CONCURRENCY` | 8 | 1 to 100 |
| `ACTION_FIREWALL_WORKER_POLL` | 1s | 100ms to 1m |
| `ACTION_FIREWALL_SWEEP_INTERVAL` | 15s | 100ms to 10m |
| `ACTION_FIREWALL_QUERY_ENDPOINT` | none | needs `ACTION_FIREWALL_EXEC_ENDPOINT` |
| `ACTION_FIREWALL_VERIFIES_CREDENTIAL` | false | needs the query endpoint |

Inline mode claims exactly the action it has just permitted (`Worker.ClaimIntent`),
so it never runs the actions of others, and it needs no timer: WASM has one thread.
Approval hook and notifier functions belong to inline mode, webhooks to queued mode.
The service refuses a configuration that mixes them, because a message without a
deliverer would wait forever.

The worker is woken by an in-process signal after a commit and polls (default 1s)
for the work of other processes. It claims only what it has a free slot for, so
nothing waits under a lease. At shutdown the HTTP server goes first, for at most
10s, because open requests wait for the worker; then the worker stops claiming and
finishes what it runs. Actions that are left over stay APPROVED for the next
process, up to the end of their execution window.

A shutdown may take as long as a recheck and an execution that have just begun (25s +
execution timeout + 10s, or the sync wait if that is longer), 10s for open requests and
5s for notifications: 80s by default. `serve` logs the figure for its settings. A
supervisor must wait longer than that (`stop_grace_period: 90s` in
`docker-compose.yml`), or it turns running executions into `UNKNOWN`.

`action-firewall migrate` applies the migrations and exits. A deployment runs it once
before the new processes start; `ACTION_FIREWALL_AUTO_MIGRATE` is for a single process.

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
- An executor without a `Querier` leaves nobody to ask: a new UNKNOWN action gets
  no `next_run_at`, and one that is found due emits `action.reconcile_exhausted` at
  once.
- The evidence of an automatic resolution is stored in
  `manual_resolve_evidence_ref`; `manual_resolved_by` stays NULL, which tells it
  from a manual one.
- An execution of v0.3 has no attempt row, so the expiry of its credential is
  unknown: the system never concludes `NOT_APPLIED` for it.

HTTP `exec/v2`: `POST {query_endpoint}` with
`{"protocol":"exec/v2","tenant_id","action_id","attempt_id","idempotency_key","action_hash"}`
and a credential whose scope is marked `"purpose":"query"`; response
`{"protocol":"exec/v2","idempotency_key":"<echo>","result":"APPLIED|...","detail":{}}`.
A query credential must never authorize a write; a missing or mismatched echo is
`INDETERMINATE`.

`exec/v2` only adds the query: the execution request stays that of v1. An answer
counts only with HTTP 200 and exactly the fields above; additions belong into
`detail`. The purpose is part of the signature too: a query credential is signed
with HMAC-SHA256 over `action-firewall/credential/query`, a zero byte and the
payload, so a downstream that does not know purposes refuses it. Credentials that
authorize an execution have no `purpose` and are byte-identical to those of v0.3.

A downstream must answer a repeated `Idempotency-Key` with the original receipt. A
refusal would be read as "nothing happened". If it declares
`verifies_credential`, it must check the expiry when it applies the action, not
when the request arrives.

## 5. Idempotency and replay

Inside the slot lock, when the slot is held:

- same `action_hash` and same actor -> **replay**: no new row, no fact fetch, no
  counter or usage change. Return the original intent with `replayed: true`.
- anything else -> the request is recorded as `REJECTED` (existing v1
  behaviour) and `Submission.IdempotencyConflict` is set. v2 answers
  `409 IDEMPOTENCY_CONFLICT` without revealing the holder.

A slot that points to an action which no longer exists stays closed (invariants 1
and 7): the submission fails with an internal error instead of taking it over.
Whoever deletes old actions must delete their slots deliberately.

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
  format_version, and the nullable search columns actor_id, tool, state and
  decision: the first 128 characters of the payload fields. A search cannot parse
  payloads, because MySQL refuses some valid JSON and one odd event would break
  the search of a tenant. Index `(tenant_id, occurred_at, action_id, seq)`
  followed by event_type and the search columns, so that filtering and counting
  do not read the payloads.
- `outbox_events` PK `event_id`: tenant_id, action_id, kind, payload, next_at,
  attempts, delivered_at, dead_at, last_error, created_at.

Migration 006 (v0.5): `usage_ledger` PK `(tenant_id, tool_name, limit_name, spec,
principal, window_start)`: reserved, settled (signed 64 bit), updated_at; index on
`window_start` for the later removal of old windows. Additive. v0.4 runs on the result
but neither settles nor releases, so its actions stay reserved until their window ends.
`principal` has the collation `utf8mb4_0900_bin`: `utf8mb4_bin` ignores trailing spaces
and would merge two principals. All key columns compare by bytes, so that the order of
the index is the one in which the program sorts keys. Readiness needs the table.

Migration 007 (v0.6): `action_bundles`, `bundle_activations`,
`bundle_shadow_stats`, `audit_anchors`.

`approval_rules` holds only routing constraints and is stored without
redaction: `{"routes":{"finance":{"disallow_self_approval":true}},
"distinct_approvers":true,"quarantine_rule_ids":["..."]}`. When a
pre-005 row has no `approval_rules`, fall back to `result_payload`, and treat
anything unreadable as forbidden. `routes` lists every required route. A
route that is not listed, a missing or null `disallow_self_approval` and an unknown
key all count as forbidden.

Events without a stored intent (for example an invalid submission) are appended
to the chain of the action id that was generated for the request.

Every mutating store call accepts `ports.Effects` (audit events, outbox events,
attempt changes) built from the post-update intent and commits it
in the same transaction. Lock order is fixed: idempotency slot(s) in key order ->
usage rows in primary-key order -> intent row -> `approval_grants` ->
`execution_attempts` -> `audit_events` -> `outbox_events`. The keys of usage rows
must be known before the intent is locked. They come from the input or from the
immutable `reservations` column, not from the effects callback, which runs later. This
also holds for `ExpireOverdue`, the only sweep that releases: it finds the actions that
have reservations, skipping locked ones, lets go of them and changes each in its own
transaction, if it is still due by then. Usage changes are not part of the effects, see section 10.

Every such call needs at least one audit event that names the resulting state;
claims, expiries and deferred queries are no exception. Only the claim of a
reconciliation writes none: it is a lease and changes no state.

The MySQL store repeats a transaction after a deadlock (1213) or a lost race for an
audit `seq` up to 10 times and after a lock wait timeout (1205) once. This is safe
because all of it was rolled back and callbacks have no side effects. A failed
COMMIT is never repeated, since its outcome is unknown: the caller has to read the
action again. An execution whose commit failed is not sent; its lease expires.

Results, evaluations, facts and attempt details are redacted. If MySQL could not
store them as JSON (nested deeper than 100, a number beyond a double, half a
surrogate pair) a marker `{"_truncated":true,"bytes":n}` takes their place, so an
odd answer cannot leave an execution without a result. `action_payload` is stored
as given, because exactly what was approved is executed.

Migration 005 replaces a check constraint. MySQL copies `action_intents` for that
and blocks writes to it meanwhile, so large installations need a maintenance
window.

Migrations take a MySQL named lock (`GET_LOCK`), and checksums are computed over
LF-normalized content. A recorded checksum also matches if it equals the hash of
the raw bytes or of the CRLF form, so databases first migrated from a Windows
checkout keep starting.

## 7. Audit

Events of one action form a chain: `event_hash = SHA-256(format_version ||
prev_hash || canonical payload)`; `seq` starts at 1 and `prev_hash` of the first
event is 64 zeros. The hash input is the plain concatenation of the version in
decimal, the 64 hex digits of `prev_hash` and the payload bytes, without
separators. The canonical payload (format version 1, `audit.Canonical`) is JSON
without whitespace and without `event_hash`. All keys, also the top-level ones,
are sorted by bytes, empty optional fields are left out, `occurred_at` is UTC cut
to microseconds, numbers keep every digit, and strings are escaped like Go's
`encoding/json` does. Verifiers hash the stored bytes and never re-encode them.
The hash does not cover the search columns; reading a chain compares them with the
payload and reports a difference as a broken chain.
Appending locks the intent row, if there is one, so events of one
action never compete for a `seq`. Chains are per action, not per tenant, to avoid serializing a
whole tenant on one row. The JSONL file becomes an optional best-effort mirror;
the console reads from the store. A line that the mirror cannot take is logged and
reported to the caller as `audit_error: audit_append_failed`, and changes nothing
else. `ACTION_FIREWALL_AUDIT_PATH=off` turns the mirror off; processes must not share
one file. Events from before v0.4 exist only in the file.

`action-firewall audit verify [-tenant ID [-action ID]]` recomputes the chains, prints
every break and goes on. Exit code 0 means that all of them are intact, 1 that at least
one is broken, 2 that the check could not be completed, which includes a named tenant or
action without events: a misspelled name must not look like a success. Until the anchors
of v0.6 exist it cannot notice that the last events of a chain or a whole chain are
missing.

The console exports every match as a stream, without a limit. An error after the first
byte breaks the connection, because a file that was cut off must not look complete.
A CSV cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return gets an
apostrophe in front: callers choose names, and a spreadsheet would run them as a formula.
The JSONL export has the values unchanged.

From v0.6 an hourly job writes a root hash over the chain heads of the previous
hour to `audit_anchors` and to an `AnchorSink` (append-only directory intended
for a WORM mount, or a signed webhook), so deleting an entire chain is detected.

## 8. Outbox, webhooks, notifications

Approval hook, result hook and channel messages are written to the outbox in the
state transaction and delivered at least once with exponential backoff (5s to
15m, max 12 attempts, then `dead_at` plus an audit event). Claiming a message moves
`next_at` past the delivery timeout, so a message whose deliverer died is due
again. `attempts` identifies the claim: an outdated deliverer cannot reschedule
or bury a message, but it may report success. Approval tokens are
never stored: they are issued at delivery time. Webhooks are signed:
`X-AF-Event-Id`, `X-AF-Timestamp`, `X-AF-Signature: v1=<hex
HMAC-SHA256(timestamp + "." + body)>`, the timestamp being Unix seconds.
Receivers must deduplicate by event id. The signature does not cover the header, so
the body repeats the id as `event_id`; receivers compare both and refuse
timestamps more than 5 minutes off.

Redirects are never followed. A 4xx answer other than 408, 425 and 429 is
permanent: the message is dead at once. Everything else is tried again. Feishu,
DingTalk and WeCom report failures with HTTP 200 and an error code in the body,
which counts as a failure to try again. Stored errors never contain the URL.

Messages exist only for receivers that are configured when the state changes.
Their kinds are `approval` (payload: only the round; everything else is read and
the tokens are issued at delivery, and an outdated round is dropped), `result` (sent
when an action reaches a state that a worker or a person will not leave by itself:
SUCCEEDED, FAILED, UNKNOWN, EXPIRED, REJECTED, QUARANTINED, unless the submission
itself was refused or quarantined, which its answer tells; the channels of the rule are
told then) and `channel`. If the receiver of a stored message is not
configured any more, that counts as a failure to try again, since another process
may know it. In inline mode the same messages go to the hook functions right after
the commit, without a retry; an error is only logged.

Config: `ACTION_FIREWALL_APPROVAL_WEBHOOK_URL`,
`ACTION_FIREWALL_RESULT_WEBHOOK_URL`, `ACTION_FIREWALL_WEBHOOK_SECRET`
(32+ bytes, required when a URL is set). Outside demo mode a placeholder is refused. The
API and the worker need the same values.

## 9. HTTP and MCP surface

| Endpoint | Behaviour |
| --- | --- |
| `POST /v1/actions/submit` | response shape unchanged plus `replayed`; waits up to `ACTION_FIREWALL_SYNC_WAIT` (default 30s) for a settled state; 202 if the action is still running then |
| `POST /v2/actions` | 202 after commit; `Prefer: wait=N` (max 30) waits until the action is settled; 200 if `terminal`, otherwise 202 |
| `GET /v2/actions/{id}` | caller's own actions only (tenant, actor type and actor id); otherwise 404 |
| `POST /v2/actions/{id}/cancel` | PENDING_APPROVAL / APPROVED -> REJECTED `CALLER_CANCELLED`; otherwise 409. Quarantined actions cannot be cancelled |
| `/mcp` tool `get_action_status` | same visibility as the GET; the name is reserved and may not be registered as an action |

v2 body: `{"action_id","state","decision","reason_code","replayed","terminal",
"approval_routes","expires_at","result","failure_class","created_at","updated_at"}`.
All v2 answers and the MCP tool use it (`firewall.ActionStatus`), and empty optional
fields are left out:

- `terminal` is true for SUCCEEDED, FAILED, REJECTED and EXPIRED only. PENDING_APPROVAL,
  UNKNOWN and QUARANTINED end a wait too, since no worker is about to finish them, but a
  query or a person can still change them: the caller has to ask again and must not treat
  them as a result.
- `decision` is that of the last evaluation. It is `allow` after an execution, also if
  people had to approve it: the recheck before it allowed the action with their grants.
- `reason_code` is always a code. What a reviewer wrote is meant for colleagues: a
  rejection gives `APPROVAL_REJECTED`, a manual resolution none.
- `result` is the stored, redacted answer of the downstream. It is the same whether the
  caller waited or asked later.
- `expires_at` is present in PENDING_APPROVAL and APPROVED, where it is the deadline.

`POST /v2/actions` answers with `Location: /v2/actions/{id}`. A wait that was honoured is
confirmed with `Preference-Applied: wait=N`, N being what was applied; a malformed
preference is ignored (RFC 7240). A held slot gives
`409 {"error":"IDEMPOTENCY_CONFLICT","action_id"}` with the id of the caller's own
rejected request, never that of the holder. Unknown paths below `/v2` are a JSON 404.

Waiting holds no database connection. A result of the same process arrives as a signal.
For those of others the wait reads the action after 250ms and then each time after half
of the time waited so far, at most 2s apart.

The approve and release-quarantine endpoints also wait up to
`ACTION_FIREWALL_SYNC_WAIT` for the worker, so their response keeps its shape. If the
recheck could not be done, both answer `502 {"error":"recheck_failed","intent"}` with the
quarantined action.

A reviewer decides about what the page showed. The body of approve may therefore name
`expected_round` (`intent.approval_round`) and that of release-quarantine
`expected_version` (`intent.version`). If the action has changed since, the answer is
`409 state_conflict` with the current state and nothing is decided. The console always
sends them. They are optional for other clients, because section 12 allows no new
required field. Rejecting is not bound to a round: it can only stop an action.

The v1 field `failure_reason` never contains what a reviewer wrote; the rules for
`reason_code` above apply to it as well.

The console API gains fields only. The `intent` object has `approval_round`,
`claim_count`, `reconcile_count`, `next_run_at` and `lease_until`. The detail has
`attempts[]` (a row of `execution_attempts` each) and `manual_actions[]`: what this
approver may do now, by state, role, four-eyes rules and the credential of the last
attempt. Names are `approve`, `reject`, `release_quarantine`, `close_quarantine`,
`resolve_unknown` and `resolve_not_applied`. It is a hint for the console; every request
is checked again.

`GET /api/v1/intents/{action_id}/timeline` returns
`{"events":[...],"chain":{"verified","error"}}`, the audit events of one action in order.
The events are returned even if the chain is broken, because they are what a person has to
look at then. An action without events, as from before v0.4, is not `verified`. An id
without action and events is a 404.

`resolve-unknown` accepts the outcome `NOT_APPLIED` next to `SUCCEEDED` and
`FAILED`: the reviewer confirms with evidence that nothing happened downstream,
the action becomes `FAILED/NOT_APPLIED` and the slot is released. It is refused
while the credential of the last attempt could still be accepted
(`credential_expires_at` + 30s; without an attempt row, `updated_at` + credential
lifetime + 30s). `FAILED` keeps the slot, as before.

A client disconnect only stops the waiting. Internal failures (store, audit) are
`503 {"error":"temporarily_unavailable","trace_id"}` and logged with the same
trace id; validation failures stay 400 with a specific safe code. Raw errors are
never returned.

Self-approval: policy-controlled in legacy single-policy mode; forbidden by
default for bundles (`approval.allow_self_approval: true` opts out). Releasing a
quarantine and resolving an `UNKNOWN` action are always forbidden for the requester.
`distinct_approvers` requires a different person per route within a round. An approver id is compared with actor
and subject ids, trimmed and case-insensitively.

An approval or rejection that loses to another change of the action is tried again
after reading the action and repeating all of these checks. A quarantine release is
not: the reviewer has to look at the new state first.

## 10. Action bundles (v0.5)

A bundle is everything one tool needs, in one directory. `serve --actions-dir DIR`
(`ACTION_FIREWALL_ACTIONS_DIR`) loads every `DIR/*/bundle.yaml`:

```yaml
apiVersion: actionfirewall/v1
kind: ActionBundle
definition: definition.yaml
policy: policy.yaml
access: { tenants: [tenant_commerce], callers: [support-agent] }
facts: { protocol: facts/v2, endpoint: "https://...", token_env: ORDERS_FACT_TOKEN, max_age: 30s, send_arguments: [amount, currency] }
executor: { protocol: exec/v2, endpoint: "https://...", query_endpoint: "https://...", timeout: 10s, verifies_credential: true }
inspect: { kind: sql/mysql, argument: sql, allow_statements: [SELECT, UPDATE], allow_tables: [orders] }
limits:
  - { name: actor_day_amount, dimension: actor, window: day, sum: arguments.amount, timezone: Asia/Shanghai }
approval: { ttl: 30m, distinct_approvers: true }
```

The argument that a limit sums needs `minimum` and `maximum` in the definition, see Limits.

`internal/bundle` (core) reads and checks bundles and compiles their policies. The
command turns endpoints into adapters. Without an actions directory the single
definition and policy file work as before: `facts/v1`, the global executor and access
for everybody. With one, `-definition` or `-policy` on the command line is an error and
their variables are ignored. The demo tools of demo mode stay registered; a second
tool of the same name is an error.

Every mistake is a startup error that names the file and the key: unknown keys, a
second document, no bundle at all, duplicate tools, a path that leaves the bundle
directory (also through a symbolic link), a missing token variable, an unknown zone, an
endpoint that is not an absolute http(s) URL or contains credentials, a timeout that
contradicts section 3. `action-firewall bundle check DIR` does the same without a
database; there a missing variable is only a note, and so is an unknown notify channel
if `ACTION_FIREWALL_NOTIFY_CHANNELS` is not set. It prints no endpoint.

Nor may a tool be missing without a word: a subdirectory that has YAML files at any depth but
no `bundle.yaml` is an error, and so is a `bundle.yaml` directly in `DIR`. Any other
subdirectory without one is ignored with a warning, which `bundle check` prints as a note.
Names that start with a dot are skipped silently, because Kubernetes keeps its files there.

`serve` loads the bundles in every role, before it opens the database. API and workers
need the same directory, like all other settings. Outside demo mode a token has at least
16 bytes and is no public placeholder. The endpoints of the environment
(`ACTION_FIREWALL_FACT_ENDPOINT`, `..._EXEC_ENDPOINT`, `..._QUERY_ENDPOINT`) then serve
only the demo tools; without demo mode a warning names those that are set. An empty
`ACTION_FIREWALL_ACTIONS_DIR` means that there is none, but an empty `--actions-dir` is an
error. The built-in replay cases for the refund policy are not offered with a directory.

A tool is open to everybody exactly if it was registered without a bundle
(`firewall.Service.RegisterAction`). `RegisterBundle` always takes the access list, and a
list that is missing permits nobody. Neither can replace the other.

If a bundle is removed while an action waits, nothing can check the action any more. As
section 3 says for every recheck that cannot be done, it ends in QUARANTINED
`RECHECK_UNKNOWN_TOOL`: nothing is sent, and slot and reservations stay held. A person
closes it, or releases it once the bundle is back. An UNKNOWN action stays UNKNOWN and is
asked about when the bundle is back.

`executor.timeout` counts for the call and its lease. Everything that has to outlast any
execution (shutdown, HTTP timeouts, the lease of an execution of v0.3) uses the longest
timeout of all tools and the process.

All mistakes of all bundles are reported together. Only rules have to wait: they are
compiled once definition, limits and `inspect` are right, and the report says so.

What bounds an evaluation is the cost limit of its rules. The limit of time is only the last
resort and 1 second, for every tool. With 50ms, as before v0.5, a container that paused
because its CPU quota was used up denied good actions.

- `definition`, `policy`, `access` and `executor` are required, `facts` exactly if the
  definition requests facts. A file has at most 64 KiB.
- A key without a value is a mistake in all three files. It would count as "not given",
  so an `allow_tables` whose entries are all commented out would allow every table.
- A bundle directory may be a symbolic link itself. Links inside it have to be relative
  and must not leave it; Kubernetes mounts a ConfigMap like that.
- Protocols have no default. `facts.protocol` is `facts/v1` or `facts/v2`, which
  `send_arguments` needs. `executor.protocol` is `exec/v1`, the execution alone, or
  `exec/v2`, which needs a `query_endpoint`; `verifies_credential` needs `exec/v2`.
- `executor.timeout` is 1s to 10m, by default that of the process.
- `token_env` is a name in capital letters. A message never repeats one that is not,
  because it may be the token itself, nor an endpoint. Variables of the gateway
  (`ACTION_FIREWALL_...`) are refused except `ACTION_FIREWALL_FACT_TOKEN`: whoever writes
  a bundle must not be able to send the secrets of the gateway to an endpoint.

### Access

`access.tenants` and `access.callers` are required and must not be empty; `"*"` is
explicit and stands alone. Entries are compared exactly, there are no patterns. A caller
is the agent id if there is an agent, otherwise the actor id. Whoever is not listed gets
the answer for an unknown tool, and MCP does not list the tool. The refusal is audited
as `action.access_denied`. The recheck looks again: an action whose caller has lost
access ends in REJECTED `ACCESS_REVOKED`, before anybody is asked for facts. Reading and
cancelling one's own actions does not need access.

The tool is looked up and access is checked before anything else of the request, so that no
mistake in it can tell a forbidden tool from an unknown one. REST gives the same bytes for
both, MCP the answer of the SDK for an unknown tool. The refusal of a forbidden tool writes
an audit event, which takes time: somebody who measures may find out that a tool exists.
MCP lists the tools of the caller of that request; without an identity only those without
a bundle.

An approver sees the policies whose `tenants` include the own tenant. Other bundles are
unknown tools for validation and replay too.

### facts/v2

The request has the fields of v1 plus `protocol`, `action_hash`, `tool` (`name`,
`version`) and `arguments` with those of `send_arguments` that the action has. The
answer must repeat `protocol` and `action_hash`; otherwise it does not count. All rules
of v1 stay, `snapshot_hash` too. `max_age` is 2m by default, at least 1s and at most 10m.
v1 stays byte-identical in both directions. An endpoint sees no argument that
`send_arguments` does not name. A query without an action hash is not sent, since any
answer would match it. `facts.Handler` answers in the protocol of the request.

An argument that `inspect` refuses is denied without asking for facts, at the submission and
at the recheck, so an endpoint never sees such a statement. If the endpoint cannot be reached,
the audit log says only that, or that it did not answer in time. The cause may name the
endpoint and goes to the log of the process, without the URL. This holds for tools without a
bundle too.

### Limits

A limit adds up what a principal does in an hour or a day. Rules read it as
`usage["name"]`: what earlier actions have reserved or settled in the window, without
the action itself. The rule adds its own amount:
`usage["actor_day_amount"] + action.arguments["amount"] > 10000`.

- `dimension` is actor, subject, target or tenant. The principal is `type/id`, so that a
  user and a service of the same name differ; that of a tenant is `tenant/<id>`. A
  missing subject refuses the submission (`subject_required`). An identity that does not
  fit the column (255 characters) is refused, not cut.
- `window` is hour or day, starting at the full hour or at midnight in `timezone` (IANA
  name, default UTC; `Local` is refused, since replicas could differ), also on days when
  the clocks change. There is one day window per calendar date: it starts at the first
  moment that shows the date, and a midnight that is repeated or skipped starts no
  second one. An hour window starts at the latest full hour that the clock has shown, so
  a change by half an hour makes one window longer.
- `sum` is `arguments.<name>` of an integer argument that is required, has a minimum of 0
  or more, so that nobody can lower a sum, and a maximum of at most 10^12. Without that
  bound a single action near the end of an int64, which only has to wait for an approval,
  would make every other submission under the same limit overflow. Without `sum` each
  action counts 1.
- `name` matches `[a-z][a-z0-9_]{0,63}`. A tool has at most 16 limits, because each one
  is a row that submissions wait for.
- A policy that names an unknown limit does not compile. A limit that no rule uses
  protects nothing and is a startup error too. To check this, only a constant name in
  brackets is allowed: `usage["name"]`, neither `usage.name` nor a computed one.
- A sum that would exceed an int64 denies with `LIMIT_OVERFLOW`, a missing or negative
  one with `MISSING_OR_INVALID_USAGE`.
- What waits for an approval is reserved. With a limit by tenant or target one caller can
  therefore use up what others need, until the actions are rejected or expire. A rule about
  the single amount or a second limit by actor keeps that small.

The submission locks the ledger rows in primary-key order after the slot, tells the
policy their sums and reserves the amount if the action takes its idempotency slot.
`reservations` keeps it: `{"counters":{...},"limits":[{"name","spec","principal",
"window_start","amount","before"}]}`. This never changes. An action that does not take
its slot stores its counters but no limits. An overdue holder of the slot releases its
amount before the sums are read. The amount is

- settled when the action becomes SUCCEEDED,
- released exactly when the action releases its slot,
- kept in every other state, UNKNOWN included.

The one implementation of all changes (`storage/lifecycle`) derives this from the old
and the new state, so no caller can forget it. A missing ledger row is no error: it must
not hold up an action.

The recheck tells the policy `before` again. Everything earlier was already counted and
later actions saw this reservation, so the sum of what is permitted keeps to the rule,
and a later submission cannot take a permit away from an earlier one. The window is
that of the submission, also if an approval comes the next day. A recheck without these
sums, because `reservations` is unreadable or the limits are others now, is denied.

In shadow mode an allowed action takes no slot and so reserves nothing. The sums are
lower there than they would be, and a limit is reached later than without shadow mode.

Everything that reserves, settles or releases in one row takes turns, up to the commit.
One principal therefore gets a few hundred submissions per second at most, and a limit
by tenant slows down the whole tenant. Claiming, approving and starting an action do not
touch the ledger, unless they find the action overdue.

`spec` is the first 16 hex digits of the SHA-256 of the JSON list
`[dimension,window,sum,timezone]` and part of the key. A limit that is defined differently therefore starts at zero.

Counters had a gap: two submissions at the same time could both miss each other. If a
definition has counters, the submission also locks one ledger row per counted principal
(`limit_name` `#submissions`, no sums) before it counts, also if it is refused then. The
principal of that row is `actor/<id>` or `subject/<id>`, because counters do not look at
the type, `spec` is empty and `window_start` always 1970-01-01, or two submissions around
midnight would not wait for each other. There is no row for a missing subject.

### SQL inspection

`inspect` parses one string argument with the TiDB parser and denies before any rule
runs. The argument must be required. An `allow_tables` that is given but empty is an
error, and `allow_functions` are written in lower case:

| Reason | When |
| --- | --- |
| `SQL_UNPARSEABLE` | the parser refuses it or warns that it left something out, the lexer of v0.3.2 refuses it (more than 16 KiB, `/*! */`, `/*+ */`, NUL, `\'`) or disagrees with the tree about the statement, it reads differently under `ANSI_QUOTES`, `NO_BACKSLASH_ESCAPES` and `PIPES_AS_CONCAT` (every `"text"`, `\n` in a string and `||`), a character beyond ASCII stands right before a backtick, or it is nested deeper than 100 parentheses or 1000 levels |
| `SQL_MULTIPLE_STATEMENTS` | not exactly one statement |
| `SQL_STATEMENT_NOT_ALLOWED` | not in `allow_statements` (SELECT, INSERT, REPLACE, UPDATE, DELETE, CREATE_TABLE, ALTER_TABLE, DROP_TABLE, TRUNCATE_TABLE, CREATE_INDEX, DROP_INDEX; nothing else can be allowed), or a definition with a tablespace, a connection, a secondary engine or an engine attribute |
| `SQL_FILE_ACCESS` | `INTO OUTFILE`, `LOAD_FILE`, `DATA DIRECTORY` or `INDEX DIRECTORY` anywhere, also if `allow_functions` has `load_file` (the parser does not know `INTO DUMPFILE`) |
| `SQL_VARIABLE_NOT_ALLOWED` | a user or system variable is read or set |
| `SQL_FUNCTION_NOT_ALLOWED` | a call that is neither on the built-in list of harmless functions nor in `allow_functions` |
| `SQL_TABLE_NOT_ALLOWED` | a table outside `allow_tables` if that is given; otherwise one in `mysql`, `sys`, `information_schema` or `performance_schema` |

If several reasons apply, the upper one in the table is given.

The report holds for a connection with the character set utf8mb4, which the executor has to
use. With gbk, gb18030 or big5 the server may take a backtick for the second half of the
character before it. The name then goes on, and a WHERE can end up in a comment, so that
combination is refused: a name in Chinese has to be written without backticks. Quotes and
line ends are never such a half, and backslashes in strings are refused anyway. In these
character sets other names may still be read differently, which gives an error or another
column, but no other rows.

Tables are compared exactly as written, `t` or `db.t`, because names may be case
sensitive. Names of common table expressions count as tables. A name that contains a dot
is refused, since it would look like `db.t`.

`INSERT ... ON DUPLICATE KEY UPDATE` counts as `REPLACE`, in `allow_statements` and in
`inspect.statement`: both overwrite the row that has the same key, which a rule about
INSERT does not expect.

The built-in list has aggregates, window functions and functions for text, numbers,
dates, JSON, conversion and comparison. It leaves out everything that waits, locks, reads
files, depends on the session, the user or the server, or is random, thus also
`LAST_INSERT_ID`, `RAND`, `UUID` and `DATABASE`. A call with a schema counts as
`schema.name`. MySQL calls a stored function of the same name if a built-in one is quoted
or, for some, if a space stands before the parenthesis: `` `now`() ``, `COUNT (id)`. This is
refused, and `allow_functions` does not change it.

Rules then read `inspect.statement` (string), `inspect.has_where`,
`inspect.where_is_constant`, `inspect.has_limit`, `inspect.has_subquery`,
`inspect.locks_rows` (bool), `inspect.table_count` (int), `inspect.tables`,
`inspect.functions` and `inspect.bound_columns` (lists of strings). They exist only for
a bundle with `inspect`.

- `has_where` and `has_limit` are those of the statement itself, not of a subquery or of
  the SELECT of an INSERT. A UNION has a WHERE if every arm has one.
- `has_subquery` is true if there is any query besides the statement itself: a subquery, a
  derived table, a common table expression, another arm of a UNION, the SELECT of an
  INSERT or a CREATE TABLE.
- `locks_rows` stands for `FOR UPDATE`, `FOR SHARE` and `LOCK IN SHARE MODE` anywhere.
- `functions` has MySQL's main name of a function, `stddev_pop` for `STD`. Operators count:
  `->` is `json_extract`, `+ INTERVAL` is `date_add`.

`where_is_constant` finds obvious cases only (`1=1`, `id=id`, `... OR TRUE`). The safe
way is to ask for the opposite: `bound_columns` are the columns, without qualifier, that
every changed row must match by `=` or `IN` with literals. AND unites, OR intersects,
everything else adds nothing. A zero, a boolean, NULL and a non-literal bind nothing,
since MySQL compares a text column to 0 as a number and matches most rows. An `IN` list
binds only if it has nothing but strings or nothing but 64-bit integers: MySQL chooses one
type for a whole list, and `id IN (18446744073709551615, 5.0)` finds -1. With several
tables, a derived table or a common table expression nothing is bound. The names are in
lower case, as MySQL ignores their case. A view counts as a table; whether its columns are
what they seem is for `allow_tables` to decide. Triggers and cascading foreign keys are not
seen either: the columns say which rows of the named table are touched, not what else changes. Literals bind without regard to the type of
the column: `code = 5` also finds the texts `5a` and `05`, so a text key needs a rule about
the argument as well.

`table_count` is the number of different tables.

The parser is linked into native builds only (`internal/inspect/mysqlsql`, build tag
`!js`); the core knows an interface. A panic, an unknown error or too deep nesting denies
as `SQL_UNPARSEABLE`. It refuses a
few valid statements such as `HANDLER`, `JSON_TABLE`, `SOUNDS LIKE`, `VALUES (...) AS new`
and a leading `TABLE t` or `VALUES`. `sql_op`, `sql_has_where` and
`sql_multi_stmt` stay for old policies. The dependency is pinned to
`github.com/pingcap/tidb/pkg/parser v0.0.0-20261215194157-6cb54a255d00` (TiDB v26.3.30),
because later ones raise the Go version of the module. A home-made parser would be
worse, and the lexer cannot see structure.

### Approval

`approval.ttl` replaces `approval_ttl` of the definition; both with different values is
an error. It is 1s to 7 days, wherever it is written. `distinct_approvers` asks for another
person on every route of a round. Without `allow_self_approval: true` nobody approves an own
action, whatever the policy says; with it, the policy decides.

Both settings hold for actions that wait already, also for those submitted before the tool
had a bundle. The rules stored with an action and the present settings of its tool apply
together, so the stricter one wins; making a tool less strict helps only new rounds. An
approval looks at both, and the recheck does not count grants that the present settings
would refuse. If the policy then still asks for an approval, a new round starts for every
route, and the event has the number of such grants as `void_approvals`.

### What the console and the audit log show

`GET /api/v1/policies/active` adds `limits`, `inspect`, `access`, `approval`
{distinct_approvers, allow_self_approval}, `facts_protocol` and `executor_protocol`, but
only for a bundle and only what it has. `access.tenants` is `["*"]` or the tenant of the
approver, never another one. `access.callers` is given if it is `["*"]` or the bundle is for
this tenant alone. The callers of a shared bundle may belong to others, so then there is only
their number, `caller_count`. Endpoints and the names of token variables are never shown.

The detail of an action adds `limits[]` {name, dimension, window, principal, window_start,
amount, before, state} and `inspection`, the report of the last evaluation that has one.
`state` is `held`, `settled` or `released`; for a refused action, which never held
anything, it is `released`. An argument that the inspector refuses has no report, only its
reason. Both come from `details.limits` and `details.inspection` of the events
`action.evaluated` and `recheck.*`, because the row does not keep them. Without limits and
inspection the fields are absent.

### Policy version

`v2-` and the SHA-256 of the canonical JSON of policy, definition, limits and `inspect`,
all decoded, so that formatting, comments and line endings do not matter. The order of
rules does, that of limits and of the lists of `inspect` does not. Canonical JSON has
sorted keys, no spaces and the escapes of `encoding/json`. A field that is added later
must be left out when empty. Access, endpoints and timeouts are not part of it. The
approval TTL is part of the definition, also if it is written in `bundle.yaml`. The other
settings of `approval` are not part of it either; they apply at once, see Approval.

An engine without limits and `inspect` also knows the v1 version of its files and
accepts actions and grants that carry it. So an upgrade invalidates no approval as long
as the files are the same. New actions get the v2 version. An action keeps the version
it was submitted with, also after a recheck by a newer process, so that its events and
grants name one version. The other way does not work: a v0.4 worker rejects an action of
v0.5 with `PERMIT_INVALIDATED`. Nothing is executed then, but all processes should be
replaced together.

## 11. Governance (v0.6)

### Policy releases

Only the policy text of a tool can be published from the console. Definition, limits,
inspection, access, endpoints and secrets stay in deployed files. A policy is valid for
all tenants, so publishing needs `policy_admin: true` on the approver identity, which no
route implies. For everybody else the endpoints of this section answer 403.

Migration 007 adds tables only:

- `policy_heads` PK `tool_name`: `seq`, `release_id` (NULL: the policy file), updated_at.
  Every process creates the missing rows of its tools with seq 0 at the start.
- `policy_releases` PK `(tool_name, release_id)`: policy_version, policy text, `base`
  (SHA-256 of the canonical definition, limits and inspection it was validated against),
  state, author, reviewer, validation report, timestamps.
- `policy_activations` PK `(tool_name, seq)`: release_id, activated_by, reason, activated_at.
- `policy_versions` PK `(tool_name, policy_version)`: `current_since`, see below.
- `policy_shadow_stats` PK `(tool_name, release_id, hour, active_decision, shadow_decision)`: count.

States: `DRAFT -> VALIDATED -> SHADOW -> APPROVED -> ACTIVE -> RETIRED`, plus `REJECTED`.
SHADOW may be skipped only with a reason, which is audited. A changed text is a new release.

- **Files.** While the head has no release, every process uses its policy file, and a changed
  file takes effect with the next start, exactly as in v0.5. After the first activation the
  database decides: a policy file that differs from the active text is ignored, and the log
  and the console say so. `action-firewall policy use-file TOOL -reason TEXT` goes back to
  the files; it is an activation like any other, with its own seq and audit event.
- **Deployment.** The active text is compiled against the deployed definition, limits and
  inspection. If those changed and it still compiles, it is used, as an unchanged policy file
  would be, and the changed `base` is audited once. If it does not compile, serve refuses to
  start and names `policy use-file`.
- **Validation** compiles the text and replays stored actions of the tool (newest first, at
  most 2,000 or 7 days) with their stored facts, counters and usage. Rows with redacted,
  truncated or missing input are skipped and counted, never guessed. The report lists loosened
  changes (a weaker decision, a missing route, a lifted ban on own approval) and tightened
  ones separately, with up to 100 examples each and the total. Loosened changes have to be
  acknowledged by naming the hash of the report; a new validation needs a new one. Zero
  replayed actions are no proof: that has to be acknowledged too.
- **Shadow** evaluates the release next to the active policy on the same input. It never
  changes an answer, asks nobody for anything, costs one evaluation and may lose statistics.
- **Approval** needs another policy admin than the author (`staging.SamePrincipal`). The
  validation must be younger than 24h and against the base of the process that is asked.
- **Activation** by a policy admin takes the head row FOR UPDATE and stores head, activation,
  both states and the audit event in one transaction. It names the seq it replaces; another
  one is 409.
- **Rollback** is the activation of a RETIRED release by one admin with a reason. It needs no
  second person, because it has to work at night, but the same base; otherwise it goes through
  a new draft.
- **Replicas** poll every 5s and swap their engines atomically; one request works with one
  engine from the beginning to the end. The poll is not the safety: StageIntent and
  BeginExecution first lock the head row FOR SHARE, before every other lock, and compare its
  seq with that of the engine that evaluated. If it differs nothing is stored, the process
  loads the head and evaluates again. So no action is permitted or sent under a policy that
  was replaced before the transaction began. A release that a process cannot compile makes
  its tool unavailable there (503, and `readyz` says why); it never falls back to another policy.
- The audit events of policies form chains of the tenant `~installation`, which no caller can
  have, with the action id `policy:<tool>`.

### Which policy version is current

During a rolling restart processes with different files work side by side. If each of them
evaluated the waiting actions of the other again, they would rewrite them forever and send a
new approval request each time. So exactly one version of a tool is current: the one with the
latest `current_since`. A process writes it for its own version when it starts and when it
loads an activation. After a deployment that is the new version, after a return to old files
the old one. A process whose version is not current goes on answering submissions, as in v0.5,
but changes no waiting action that has a version it does not accept: a claim of such an action
is given back for 5s (the action stays APPROVED and its execution window goes on), an approval
or a release is refused with 409 `policy_changed`.

### Waiting actions when the policy changes

A process with the current version evaluates a waiting action with an outdated version again,
with fresh facts and the counters and usage of its submission, without grants and without
waivers: deny -> REJECTED, allow -> goes on (PENDING_APPROVAL -> APPROVED), approve -> a new
round with the routes of the new policy, quarantine -> QUARANTINED. The row takes the new
policy_version. The event `policy.reevaluated` has both versions. This replaces
PERMIT_INVALIDATED and APPROVAL_INVALIDATED for a changed policy; a changed action hash still
gives them.

- APPROVED: at the recheck, before anything is sent. If the answer is allow the same recheck
  goes on. PENDING_APPROVAL: by a worker sweep, at most 100 per run, oldest first. If the facts
  cannot be fetched the action stays as it is and is tried again after a growing delay until it
  expires; its deadline never moves. An approval of an outdated version is refused with 409
  `policy_changed`, stores no grant and makes the sweep take this action next.
- QUARANTINED: stays. Its release is evaluated under the current version and waives nothing of
  the old one: the reviewer saw other rules. UNKNOWN and EXECUTING are not touched.
- An approver never approves something else than was shown: the round changes with every new
  evaluation that asks for approval, and so does the token.
- If the limits of the tool are others now (`Intent.SeenUsage`), the reservations do not fit and
  the action ends in REJECTED `PERMIT_INVALIDATED`.
- `Engine.Accepts` decides what an outdated version is. Comments and layout are no change. Every
  other change is one, also if only a notification channel differs.

### Rotation of secrets

Each of the four HMAC secrets has an optional `..._PREVIOUS`. The key id is the first 16 hex
digits of HMAC-SHA-256(secret, "action-firewall/key-id/v1"). Nobody configures it.

- Approval tokens, execution and query credentials and webhooks are signed with the current
  secret and carry its key id: tokens inside, the others as header `X-AF-Key-Id`, which is
  additive. Verification accepts both secrets. A receiver learns the new secret first.
- `executor.secret_env` in a bundle names a credential secret of its own, with
  `<name>_PREVIOUS`. Otherwise every downstream that checks credentials could forge them for
  the tools of the others. Without the key the global secret is used, as before.
- Idempotency: a submission derives the key with both secrets, locks both slots in key order,
  treats the holder of either as the holder and takes both. So processes with the old, the
  new or both secrets protect each other during a rolling restart. BeginExecution checks both.
- The previous idempotency secret may be dropped only after `action-firewall secrets
  rekey-slots`. It derives the new key of every old slot from the stored action, checks first
  that the old secret gives the stored key, and points the new slot at the same action. It can
  be interrupted, repeated and run next to live traffic, and ends with a count of what it could
  not convert (exit code 1). Serve refuses to start if there are slots of an unknown key id,
  unless ACTION_FIREWALL_ALLOW_ORPHANED_SLOTS=true. Slots from before v0.6 have no
  key id and nobody can prove which secret made them, since the key arguments may have changed
  too. Serve tries the newest 20 and only warns if neither secret gives their key.

### Sign-in with OIDC

`ACTION_FIREWALL_OIDC_CONFIG` names a YAML file with a list of issuers: `issuer`, `audience`,
`algorithms` (RS256, ES256 only), optional `jwks_url`, `clock_skew` (default 30s, at most 60s),
`callers` (tenant or tenant_claim, principal_claim, principal_type, agent_claim, subject_claim),
`approvers` (tenant or tenant_claim, principal_claim, roles_claim, roles: {name: {routes,
policy_admin}}) and optional `required_amr`. Unknown keys are errors, like in a bundle.

- Signature, key id, `iss`, `aud`, `exp`, `nbf` and `iat` are checked. `none`, HMAC and every
  algorithm that is not listed are refused before a key is looked up; a key is used only with
  its own type. A token counts for one use only: the audience of callers and that of approvers
  differ, or serve refuses to start. So a caller cannot approve with the own token.
- JWKS come over https only (http for loopback), of bounded size and time, without redirects to
  another host. They are cached, fetched again for an unknown key id at most every 30s, and
  kept for at most 24h while the issuer does not answer.
- One issuer uses the same principal_claim for callers and approvers. Otherwise nobody could
  tell that a requester approves the own action. Two issuers of one tenant share its ids: the
  same id is the same person. The release notes say so.
- Static tokens go on working next to it. An id that no column can hold is refused, never cut.
- Migration 008 widens the columns of approvers, reviewers and resolvers to utf8mb4, 128
  characters. It is additive for the code of v0.5.

### Audit anchors

Hash chains show a changed event, but not a chain that was cut at its end or removed. So a
worker job, one at a time through a row lock, closes every full hour 10 minutes later. Its root
is the SHA-256 of the previous root and the sorted lines `tenant, action, last seq, last hash` of
every chain with an event in that hour. Table `audit_anchors` PK `hour`: chains, events, root,
previous_root, closed_at. An hour without events has an anchor too. Events that commit later
than that with an older time belong to the hour in which the anchor job first sees them.

Each anchor also goes to an AnchorSink: an append-only JSONL directory
(`ACTION_FIREWALL_ANCHOR_DIR`, for a WORM mount) or a signed webhook through the outbox
(`ACTION_FIREWALL_ANCHOR_WEBHOOK_URL`). Without a sink, somebody who can write to the whole
database can forge both; the log says so once. `audit verify` checks chains and anchors, and
`-anchors DIR` compares with the external copy. A missing chain, a cut end and a rewritten
chain are reported with their hour. Once a day a worker verifies what changed since the last
run and all anchors.

### Metrics

`ACTION_FIREWALL_METRICS_ADDR` (off by default) serves Prometheus text on a listener of its own:
submissions and decisions by tool, actions by state and the age of the oldest waiting one,
executions with their duration, unknown results and reconciliations, expired leases, outbox
backlog and dead messages, repeated transactions, time and result of the last audit
verification, active policy release, shadow differences. No label holds a tenant, an actor or an
action. `docs/operations/alerts.yml` has rules for what needs a person, and
`docs/operations/runbook.md` says what to do about each.

### Approval operations

- `approval.escalate_after` and `approval.escalate_notify` (channels) in a bundle: one message
  per round for an action that still waits.
- Reassignment: an approver of a route names another approver of the same route. From then on
  only that person decides this route in this round, or whoever a policy admin names. It never
  gives anybody a right that they do not have.
- Delegation: an approver lets another person decide one of their routes for at most 14 days
  (`approval_delegations`), not further. The grant names both. An action whose requester is
  either of them cannot be approved through it, and with distinct_approvers both count as used.
  Both of them and policy admins can end it at once.
- Both are audited, delegations in the chain `delegation:<id>` of their tenant.

### Retention

`ACTION_FIREWALL_OUTBOX_RETENTION` (default 30 days) removes delivered messages. Usage windows
that ended more than 40 days ago are removed, but none that an action which still waits or is
UNKNOWN has reserved in. The gateway never removes actions, slots, attempts or audit events.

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
- `internal/faulttest` kills, suspends and disconnects real processes and then checks
  the invariants of section 1 from the outside. `ACTION_FIREWALL_SOAK=3m go test -run
  TestSoak ./internal/faulttest` does so at random; run it after a change of
  the store, the engine or the worker.
- `CGO_ENABLED=0`, Go 1.25 language level, `GOOS=js GOARCH=wasm` build of
  `cmd/action-firewall` must keep working. New dependencies need a reason here.
- LF line endings, `gofmt`, `go vet`. English comments, only where the reason is
  not obvious from the code.
