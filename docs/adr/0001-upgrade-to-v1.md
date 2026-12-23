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
`PERMIT_INVALIDATED`, and the caller may submit the action again. A recheck that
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
connections after 20s.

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
attempt changes, usage changes) built from the post-update intent and commits it
in the same transaction. Lock order is fixed: idempotency slot(s) in key order ->
usage rows in primary-key order -> intent row -> `approval_grants` ->
`execution_attempts` -> `audit_events` -> `outbox_events`. The keys of usage rows
must be known before the intent is locked. They come from the input or from the
immutable `reservations` column, not from the effects callback, which runs later. This
also holds for sweeps: they find their rows without a lock and then change each action
in its own transaction if it has reservations.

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
itself was refused) and `channel`. If the receiver of a stored message is not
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
database; there a missing variable is only a note.

### Access

`access.tenants` and `access.callers` are required and must not be empty; `"*"` is
explicit. A caller is the agent id if there is an agent, otherwise the actor id.
Whoever is not listed gets the answer for an unknown tool, and MCP does not list the
tool. The refusal is audited as `action.access_denied`. The recheck looks again: an
action whose caller has lost access ends in REJECTED `ACCESS_REVOKED`. Reading and
cancelling one's own actions does not need access.

### facts/v2

The request has the fields of v1 plus `protocol`, `action_hash`, `tool` (`name`,
`version`) and `arguments` with those of `send_arguments` that the action has. The
answer must repeat `protocol` and `action_hash`; otherwise it does not count. All rules
of v1 stay, `snapshot_hash` too. `max_age` is 2m by default and at most 10m. v1 stays
byte-identical in both directions.

### Limits

A limit adds up what a principal does in an hour or a day. Rules read it as
`usage["name"]`: what earlier actions have reserved or settled in the window, without
the action itself. The rule adds its own amount:
`usage["actor_day_amount"] + action.arguments["amount"] > 10000`.

- `dimension` is actor, subject, target or tenant. The principal is `type/id`, so that a
  user and a service of the same name differ. A missing subject refuses the submission
  (`subject_required`). An identity that does not fit the column is refused, not cut.
- `window` is hour or day, starting at the full hour or at midnight in `timezone` (IANA
  name, default UTC), also on days when the clocks change.
- `sum` names an integer argument that is required and has a minimum of 0 or more, so
  that nobody can lower a sum. Without `sum` each action counts 1.
- A policy that names an unknown limit does not compile. A limit that no rule uses
  protects nothing and is a startup error too.
- A sum that would exceed an int64 denies with `LIMIT_OVERFLOW`.

The submission locks the ledger rows in primary-key order after the slot, tells the
policy their sums and reserves the amount if the action takes its idempotency slot.
`reservations` keeps it: `{"counters":{...},"limits":[{"name","spec","principal",
"window_start","amount","before"}]}`. This never changes. The amount is

- settled when the action becomes SUCCEEDED,
- released exactly when the action releases its slot,
- kept in every other state, UNKNOWN included.

The one implementation of all changes (`storage/lifecycle`) derives this from the old
and the new state, so no caller can forget it. A missing ledger row is no error: it must
not hold up an action.

The recheck tells the policy `before` again. Everything earlier was already counted and
later actions saw this reservation, so the sum of what is permitted keeps to the rule,
and a later submission cannot take a permit away from an earlier one. The window is
that of the submission, also if an approval comes the next day.

`spec` is the start of the SHA-256 of dimension, window, sum and timezone and part of
the key. A limit that is defined differently therefore starts at zero.

Counters had a gap: two submissions at the same time could both miss each other. If a
definition has counters, the submission also locks one ledger row per counted principal
(`limit_name` `#submissions`, no sums) before it counts.

### SQL inspection

`inspect` parses one string argument with the TiDB parser and denies before any rule
runs:

| Reason | When |
| --- | --- |
| `SQL_UNPARSEABLE` | the parser refuses it, the lexer of v0.3.2 and the tree disagree about the statement, or it reads differently under `ANSI_QUOTES` with `NO_BACKSLASH_ESCAPES` |
| `SQL_MULTIPLE_STATEMENTS` | not exactly one statement |
| `SQL_STATEMENT_NOT_ALLOWED` | not in `allow_statements` (SELECT, INSERT, REPLACE, UPDATE, DELETE, CREATE_TABLE, ALTER_TABLE, DROP_TABLE, TRUNCATE_TABLE, CREATE_INDEX, DROP_INDEX; nothing else can be allowed) |
| `SQL_FILE_ACCESS` | `INTO OUTFILE`, `INTO DUMPFILE`, `LOAD_FILE` anywhere |
| `SQL_VARIABLE_NOT_ALLOWED` | a user or system variable is read or set |
| `SQL_FUNCTION_NOT_ALLOWED` | a call that is neither on the built-in list of harmless functions nor in `allow_functions` |
| `SQL_TABLE_NOT_ALLOWED` | a table outside `allow_tables` if that is given; otherwise one in `mysql`, `sys`, `information_schema` or `performance_schema` |

Tables are compared exactly as written, `t` or `db.t`, because names may be case
sensitive. Names of common table expressions count as tables.

Rules then read `inspect.statement` (string), `inspect.has_where`,
`inspect.where_is_constant`, `inspect.has_limit`, `inspect.has_subquery`,
`inspect.locks_rows` (bool), `inspect.table_count` (int), `inspect.tables`,
`inspect.functions` and `inspect.bound_columns` (lists of strings). They exist only for
a bundle with `inspect`.

`where_is_constant` finds obvious cases only (`1=1`, `id=id`, `... OR TRUE`). The safe
way is to ask for the opposite: `bound_columns` are the columns, without qualifier, that
every changed row must match by `=` or `IN` with literals. AND unites, OR intersects,
everything else adds nothing. A zero, a boolean, NULL and a non-literal bind nothing,
since MySQL compares a text column to 0 as a number and matches most rows. With several
tables nothing is bound.

The parser is linked into native builds only (`internal/inspect/mysqlsql`, build tag
`!js`); the core knows an interface. A panic or too deep nesting denies. It refuses a
few valid statements such as `HANDLER` and `JSON_TABLE`. `sql_op`, `sql_has_where` and
`sql_multi_stmt` stay for old policies. The dependency is pinned to
`github.com/pingcap/tidb/pkg/parser v0.0.0-20261215194157-6cb54a255d00` (TiDB v26.3.30),
because later ones raise the Go version of the module. A home-made parser would be
worse, and the lexer cannot see structure.

### Approval

`approval.ttl` replaces `approval_ttl` of the definition; both with different values is
an error. `distinct_approvers` asks for another person on every route of a round.

### Policy version

`v2-` and the SHA-256 of the canonical JSON of policy, definition, limits and `inspect`,
all decoded, so that formatting, comments and line endings do not matter. The order of
rules does. A field that is added later must be left out when empty. Access, endpoints
and timeouts are not part of it.

An engine without limits and `inspect` also knows the v1 version of its files and
accepts actions and grants that carry it. So an upgrade invalidates no approval as long
as the files are the same. New actions get the v2 version.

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
- `internal/faulttest` kills, suspends and disconnects real processes and then checks
  the invariants of section 1 from the outside. `ACTION_FIREWALL_SOAK=3m go test -run
  TestSoak ./internal/faulttest` does so at random; run it after a change of
  the store, the engine or the worker.
- `CGO_ENABLED=0`, Go 1.25 language level, `GOOS=js GOARCH=wasm` build of
  `cmd/action-firewall` must keep working. New dependencies need a reason here.
- LF line endings, `gofmt`, `go vet`. English comments, only where the reason is
  not obvious from the code.
