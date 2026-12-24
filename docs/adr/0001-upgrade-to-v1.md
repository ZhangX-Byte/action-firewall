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
  `executor`, `ports`, `firewall`, `worker`, `bundle`, `release` (the life of a policy
  text), `keys` (HMAC secrets and their rotation) and `anchor` (audit anchors, their copies and the
  verification of the audit log). `oidc` and `metrics` are not core, but
  keep the same rule: none of these packages may import `storage/*`, `api`, `mcp`, `webui`, `demobackend` or `cmd/*`.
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
- `sdk` is the only package for other modules. It imports the standard library only. For it the
  module is called `github.com/ZhangX-Byte/action-firewall` since v1.0; before, it was `action-firewall`,
  which nobody could import. Strings such as `action-firewall/anchor/v1` in hashes and
  signatures are formats and not the name of the module, so they stay.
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
given for. If the action hash differs, the recheck ends in REJECTED with
`PERMIT_INVALIDATED` (`APPROVAL_INVALIDATED` if people approved the action,
`QUARANTINE_RELEASE_INVALIDATED` if a reviewer released it), and the caller may submit
the action again. If the policy has changed meanwhile, the action is evaluated again, see
section 11. A recheck that
could not be done, for example because the fact provider is down, never executes: it
ends in QUARANTINED with failure class `PRE_EXECUTION` and a `RECHECK_...` reason, and
a reviewer decides. What the recheck reads from the store is read up to 4 times within
3 seconds first, so a short failure of the database does not need a person.

Whenever an action (re)enters PENDING_APPROVAL it gets a fresh `expires_at` and
starts a new `approval_round`; whenever it (re)enters APPROVED it gets a fresh
execution window, except when a lease expires or a claim is given back (section 11),
which must not extend it. An action that is evaluated again and stays in
PENDING_APPROVAL does not enter it: it gets a new round but keeps its `expires_at`. A new round
needs every required route again, also those granted in an earlier round: people
approved facts that no longer hold.

Counters say what happened before an action was submitted. Their values are kept in
`reservations` (`{"counters":{"actor_tool_10m":3}}`) and the recheck uses them again.
If it counted anew, a later submission would count against an earlier one, and a burst
would send the actions into quarantine that had been permitted before it. Rows without
stored counters are counted again.

`next_run_at` is the earliest time a worker may act: claim the action in
APPROVED (NULL means now, as v0.3 rows have none), query it in UNKNOWN (NULL
means that only a person can resolve it), evaluate it again in PENDING_APPROVAL if its
policy version is outdated (NULL means that nobody has tried). The oldest is served first.

`claim_count` counts the claims of one permit. It returns to 0 with every fresh
permit and is kept when a lease expires. "After 5 claims" means that the lease of
the fifth claim expired. A claim that is given back is not counted.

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
UNKNOWN until a query, or a person if there is no query endpoint, resolves it. If the host
was lost during a decision, the head of the policy (section 6) is held as well, but shared:
others go on deciding, and only changes of the policy are refused with `policy_busy` until
then.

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
role unless the database answers and has the tables and named indexes of this version, so a worker that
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

### After a restore

A restored database does not know what was executed after the backup. An action that waits in it,
or that somebody submits again, looks new. `ACTION_FIREWALL_ASK_FIRST=true` therefore makes a
worker ask the query endpoint about the idempotency key, after the commit of `EXECUTING` and
before the request. Only `NOT_APPLIED` lets it send. Every other answer, and none, ends in
UNKNOWN with the reason `ASKED_FIRST_<answer>`: the slot stays held, and the reconciler or a
person decides. The question uses up part of the execution timeout. `serve` refuses the setting
if a tool has no query endpoint. The endpoint has to look for the key, not only for the attempt,
which is a new one. It is off by default; docs/operations/backup-restore.md has the procedure.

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
  once if it was sent more than 10 minutes ago. Before that another process may be the one
  that has the query endpoint, because processes are replaced one after the other.
- A claim that asks nobody is not one of the 10: the process does not have the tool, or no
  `Querier` in these 10 minutes, or no credential can be issued. The action stays due, after half
  the time since it was sent, at least 30s and at most 1h, and `reconcile_count` goes back.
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

An answer to an execution that contradicts itself proves nothing: `SUCCEEDED`, or a status that
says that it is still going on, next to an error or to a `code` other than 0 is `UNKNOWN`. FAILED would
free the slot, and the action could happen twice.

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
executed action look new. Section 11 defines the only supported rotation of the secret.
During it an action has two keys, and "the slot is held" means that either of its slots is.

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

Migration 007 (v0.6): the five `policy_...` tables of section 11, and the indexes
`action_intents (state, tool_name, policy_version, next_run_at, created_at)`,
`action_intents (tool_name, created_at)` and `idempotency_slots (key_id, updated_at)`. MySQL
builds them online. Additive: v0.5 runs on the result, but uses its policy files whatever
was activated, so nothing may be activated before all processes run v0.6. Readiness needs the
tables.

Migration 008 (v0.6):

- `action_intents`: `round_started_at` and `escalated_at DATETIME(6) NULL`; index `(state,
  tool_name, escalated_at, round_started_at, created_at)`.
- `approval_grants`: `on_behalf_of`, `delegation_id`, both NULL or neither.
- `manual_resolved_by`, `quarantine_reviewed_by` and `approved_by` become `VARCHAR(128)` with
  the collation `utf8mb4_0900_bin`. The rows keep their bytes.
- `audit_events`: index `(occurred_at)`.
- `approval_reassignments` PK `(tenant_id, action_id, route_id, round)`, foreign key to the
  action: assigned_to, assigned_by, reason, assigned_at.
- `approval_delegations` PK `(tenant_id, delegation_id)`: route_id, delegator, delegate, reason,
  created_at, ends_at, ended_at, ended_by; indexes by delegate, by delegator and by time. Checks:
  two people, at most 14 days, an end has a person.
- `audit_anchors` PK `hour` and its lines `audit_anchor_chains` PK `(tenant_id, action_id,
  last_seq)`, unique `(hour, tenant_id, action_id)`: last_hash, events.
- `audit_jobs` PK `job`: owner, lease_until, finished_at, result. The rows `anchors` and
  `verification` are locks of their jobs.

MySQL changes the character set of a column only by copying the table, and blocks writes to
`action_intents` and `approval_grants` meanwhile. Large installations need a maintenance window;
the indexes are built online. Additive: v0.5 runs on the result. But it knows
neither reassignments nor delegations and leaves `round_started_at` as it was when it begins a
round. So all processes have to run v0.6 before the first reassignment or delegation and
before a bundle sets `escalate_after`. Readiness needs the tables and columns.

Migration 009 (v1.0): the indexes `outbox_events (kind, delivered_at, dead_at, next_at)`, for the due
messages of one kind, and `action_intents (tenant_id, created_at, action_id)`, for the newest
actions of a tenant. MySQL builds both online. v0.6 runs on the result. The queries name both
indexes, so readiness needs them, and `serve` does not start before the migration.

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
in the same transaction. Lock order is fixed: the row of `policy_heads` (shared for a
decision, exclusive for a change of policies), with the other policy tables under it ->
idempotency slot(s) in key order -> usage rows in primary-key order -> intent row ->
`approval_reassignments` -> `approval_delegations` -> `approval_grants` -> `execution_attempts` ->
`audit_events` -> `outbox_events`. The jobs of `audit_jobs` lock their row there first and no
intent. A grant locks its delegation shared, creating or ending one takes it exclusively and
without an intent. The removal of old rows locks nothing else, skips locked rows and waits for
nobody. Only a
submission with two keys may lock two intents, in the order of their ids. The keys of usage rows
must be known before the intent is locked. They come from the input or from the
immutable `reservations` column, not from the effects callback, which runs later. This
also holds for `ExpireOverdue`, the only sweep that releases: it finds the actions that
have reservations, skipping locked ones, lets go of them and changes each in its own
transaction, if it is still due by then. Usage changes are not part of the effects, see section 10.
The renewal of the current policy version (section 11) locks nothing but its row of
`policy_versions`, by primary key.

MySQL serves locks in the order of the requests: as long as a change of policies waits for the
head, every later decision about the tool waits behind it. So a change of policies waits at most
3s for a lock (`ports.PolicyLockWait`). Then nothing has changed and it fails with
`ports.ErrPolicyBusy`, 503 `policy_busy` with `Retry-After` in the console. This and the time that
the change itself takes bound what a decision may lose. A change whose host disappears before
its COMMIT holds the head exclusively, so nobody can decide anything about the tool. MySQL
therefore ends its session after 10s without a statement, not after 60s as for others
(section 4). The transaction has a connection of its
own for that, because MySQL 8.4 takes the lock wait of a statement from the session only.

Every such call needs at least one audit event that names the resulting state;
claims, expiries and deferred queries are no exception. Only the claim of a
reconciliation writes none: it is a lease and changes no state. The same goes for the
claim of an outdated action (section 11), which changes `next_run_at` and not even the version.
An escalation has an audit event, but does not change the version or `updated_at` either, so that
an approval which somebody has on the screen still fits.

The MySQL store repeats a transaction after a deadlock (1213) or a lost race for an
audit `seq` up to 10 times, with random pauses that double up to half a second, and
after a lock wait timeout (1205) once. This is safe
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

`action-firewall audit verify [-anchors DIR | -tenant ID [-action ID]]` recomputes the chains,
prints every break and goes on. Without `-tenant` it then checks the anchors (section 11), which
show that the end of a chain or all of it is missing. Exit code 0 means that all of them are intact, 1 that at least
one is broken, 2 that the check could not be completed, which includes a named tenant or
action without events: a misspelled name must not look like a success. A copy of the anchors that
is empty or lacks hours is 2 as well, because these were not compared.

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
or bury a message, but it may report success. A worker delivers up to 4 messages of each kind at the
same time and claims only what it has a free place for. So a receiver of results that hangs does not
hold up approvals, which expire. All chat channels are one kind. A kind that a process does not know
is left to the others. Approval tokens are
never stored: they are issued at delivery time. Webhooks are signed:
`X-AF-Event-Id`, `X-AF-Timestamp`, `X-AF-Signature: v1=<hex
HMAC-SHA256(timestamp + "." + body)>`, the timestamp being Unix seconds, and
`X-AF-Key-Id` (section 11).
Receivers must deduplicate by event id. The signature does not cover the header, so
the body repeats the id as `event_id`; receivers compare both and refuse
timestamps more than 5 minutes off.

Redirects are never followed. A 4xx answer other than 408, 425 and 429 is
permanent: the message is dead at once. Everything else is tried again. Feishu,
DingTalk and WeCom report failures with HTTP 200 and an error code in the body,
which counts as a failure to try again. Stored errors never contain the URL.

Callers choose the summary and parts of other texts of a chat message. In a message for a chat
each of them is one line without markup: it cannot add a line, a link, a mention or code that looks as if the
gateway had written it. The generic payload has the texts as they are, so a receiver that
shows them has to escape them.

Messages exist only for receivers that are configured when the state changes.
Their kinds are `approval` (payload: only the round; everything else is read and
the tokens are issued at delivery, and an outdated round is dropped; the `action` in the body is
that of the detail view, section 9), `result` (sent
when an action reaches a state that a worker or a person will not leave by itself:
SUCCEEDED, FAILED, UNKNOWN, EXPIRED, REJECTED, QUARANTINED, unless the submission
itself was refused or quarantined, which its answer tells; the channels of the rule are
told then) and `channel`, which is also that of a reminder (section 11). A reminder says so in its
title, and its generic payload has `reminder: true`, `waiting_since` and `expires_at`; other
messages have none of these. From v0.6 the worker also delivers messages of the kind `anchor`
(section 11), which it hands to the package of the anchors and not to the service. If the receiver of a stored message is not
configured any more, that counts as a failure to try again, since another process
may know it. In inline mode the same messages go to the hook functions right after
the commit, without a retry; an error is only logged.

Config: `ACTION_FIREWALL_APPROVAL_WEBHOOK_URL`,
`ACTION_FIREWALL_RESULT_WEBHOOK_URL`, `ACTION_FIREWALL_WEBHOOK_SECRET`
(32+ bytes, required when a URL is set). Outside demo mode a placeholder is refused. The
API and the worker need the same values. No bundle may have this secret as its own (section 11).

## 9. HTTP and MCP surface

| Endpoint | Behaviour |
| --- | --- |
| `POST /v1/actions/submit` | response shape unchanged plus `replayed`; waits up to `ACTION_FIREWALL_SYNC_WAIT` (default 30s) for a settled state; 202 if the action is still running then |
| `POST /v2/actions` | 202 after commit; `Prefer: wait=N` (max 30) waits until the action is settled; 200 if `terminal`, otherwise 202 |
| `GET /v2/actions/{id}` | caller's own actions only (tenant, actor type and actor id); otherwise 404 |
| `POST /v2/actions/{id}/cancel` | PENDING_APPROVAL / APPROVED -> REJECTED `CALLER_CANCELLED`; otherwise 409. Quarantined actions cannot be cancelled |
| `/api/v1/policies/releases...` | policy releases, see section 11 |
| `GET /api/v1/inbox` | what waits for approval, with what the approver may do about each route |
| `GET /api/v1/intents?include=action`, `GET /api/v1/inbox?include=action` | each item also has its `action`, as in the detail view (below), so that a list can say "Refund ¥680" |
| `POST /api/v1/intents/{id}/reassign` | one person decides a route in this round, section 11 |
| `GET, POST /api/v1/delegations`, `POST /api/v1/delegations/{id}/end` | section 11 |
| `GET /api/v1/approvers` | the names that the gateway knows, and whether these are all |
| `GET /api/v1/audit/chain` | one audit chain in order, also one that belongs to no action |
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

What people approve is what is executed, so the detail view, the lists and the approval webhook
show the target and every argument of the `action` in full (`firewall.ShownAction`). Patterns that look for
secrets in a text are not applied to them: a caller could write a statement whose live
part matches, and it would be missing from what the approver reads. An argument whose name is that of a
secret (it contains `password`, `token`, `secret`, ...) is hidden, always and as a whole. The
summary and the evidence, which nobody executes, are redacted. Characters that a screen
does not show or that change the direction of the text appear as their number, as in
`[U+202E]`, in arguments and summary.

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

For approval operations (section 11) the `intent` object has `round_started_at` and
`escalated_at`, the detail has `routes[]`, the same as in the inbox, and `reassignments[]` of all
rounds, and a grant has `on_behalf_of` and `delegation_id`. `approve` and `reject` take an optional
`delegation_id`. Callers see none of this: `/v1`, `/v2` and MCP answer as before.

The audit search, its export and `audit/chain` take `scope=installation` for the chains of
`~installation`: policies and anchors. They concern all tenants, so only policy admins get them,
and without the parameter they are never in an answer. An authenticator that names a tenant which
is no identifier, such as this one, or a person without an id is answered with 401.

An invalid credential is always a 401. If there is an `Authorization` header, `X-API-Key` is not
looked at, and a token that OIDC refuses is not tried in any weaker way. Credentials come in
headers only; the gateway sets and reads no cookie, so there is nothing that another site could use.
Only `/api/v1/sign-in` and what is below it need no credential, because they lead to one.
`GET /api/v1/meta` has `approver.issuer` if the person signed in with OIDC.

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
executor: { protocol: exec/v2, endpoint: "https://...", query_endpoint: "https://...", timeout: 10s, verifies_credential: true, secret_env: ORDERS_CREDENTIAL_SECRET }
inspect: { kind: sql/mysql, argument: sql, allow_statements: [SELECT, UPDATE], allow_tables: [orders] }
limits:
  - { name: actor_day_amount, dimension: actor, window: day, sum: arguments.amount, timezone: Asia/Shanghai }
approval: { ttl: 30m, distinct_approvers: true, escalate_after: 15m, escalate_notify: [ops-room] }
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
`eval`, `bench` and `replay` take one bundle with `-bundle DIR` instead of `-definition` and
`-policy`. They look at no variable, and the sums of the limits come from the input.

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

If a process is given an action of a tool that it does not have, a newer process may have
it. So it gives the claim back (`UNKNOWN_TOOL`, section 11) as long as the current version of
the tool gives a sign of life, and 2 minutes longer. Inline mode has no other process and does not wait.

If a bundle is removed while an action waits, nothing can check the action any more. As
section 3 says for every recheck that cannot be done, it ends in QUARANTINED
`RECHECK_UNKNOWN_TOOL`: nothing is sent, and slot and reservations stay held. A person
closes it, or releases it once the bundle is back. If its execution window ends within
those 2 minutes, it ends in EXPIRED instead. An UNKNOWN action stays UNKNOWN and is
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
- `executor.secret_env` (v0.6, optional, section 11) follows the same rules, without the
  exception, and its secret and that in `<name>_PREVIOUS` have at least 32 bytes and differ.
  Neither may equal one of the four secrets of the gateway, current or previous. `bundle check`
  compares with those that are set where it runs.
  A name that ends with `_PREVIOUS` is refused: the old secret would stay in use. So is a
  variable that any bundle names as `token_env`, because the endpoint of that bundle would
  receive the secret. Tools may share a secret. `bundle check` gives a note if neither
  variable is set; everything else, also if only the previous one is, is a mistake there
  too. It prints the key id of a secret that is set, so that both sides can be compared.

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

`escalate_after` and `escalate_notify` (v1.0, section 11) are given together or not at all.
`escalate_after` is 1s to 7 days and shorter than the TTL, or it would never happen; without a TTL
in the files `serve` compares with the default of the process. The channels must be configured,
like those of a rule.

### What the console and the audit log show

`GET /api/v1/policies/active` adds `limits`, `inspect`, `access`, `approval`
{distinct_approvers, allow_self_approval, escalate_after, escalate_notify}, `facts_protocol` and `executor_protocol`, but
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
it was submitted with as long as that is accepted, also after a recheck by a newer process,
so that its events and grants name one version. It gets another one only if it is evaluated
again because of a changed policy (section 11). The other way does not work: a v0.4 worker rejects an action of
v0.5 with `PERMIT_INVALIDATED`. Nothing is executed then, but all processes should be
replaced together.

## 11. Governance (v0.6)

### Policy releases

Only the policy text of a tool can be published from the console. Definition, limits,
inspection, access, endpoints and secrets stay in deployed files. A policy is valid for
all tenants, so publishing needs `policy_admin: true` on the approver identity, which
neither a route nor `can_manage` implies. For everybody else the endpoints of this section
answer 403.

| Endpoint below `/api/v1/policies/releases` | Body |
| --- | --- |
| `GET ?tool=&state=&limit=&offset=` | newest first, without texts; for one tool also its latest 50 `activations` |
| `POST` | `tool`, `yaml`; 201 with the DRAFT, 422 `policy_invalid` if it does not compile |
| `GET /{tool}/{release_id}` | with text, report, `findings` to acknowledge and `shadow_stats` |
| `POST .../validate`, `/shadow`, `/approve`, `/reject` | `expected_revision`, `reason`, `acknowledged_report` (approve only) |
| `POST .../activate` (APPROVED), `/rollback` (RETIRED) | `replaces_seq`, `reason` |

What somebody else has changed is 409: `release_conflict` (another revision),
`invalid_release_state`, `policy_changed` (another seq), `validation_outdated`,
`findings_not_acknowledged`, `shadow_taken`. So is `validation_running`: a process does one
validation at a time. 503 `policy_busy` means that a lock was not free (section 6). Both have
`Retry-After`. The author gets 403 `SAME_AUTHOR_FORBIDDEN`.
Authors and approvers of different tenants are compared by name only, which can refuse too
much but never too little; the audit event names the tenant of each. `GET
/api/v1/policies/active` has `source` (file or console), `seq`, `release_id`,
`file_ignored` and `unavailable`.

Migration 007 adds these tables and three indexes (section 6):

- `policy_heads` PK `tool_name`: `seq`, `release_id` (NULL: the policy file), updated_at.
  Whoever needs a missing row creates it with seq 0.
- `policy_releases` PK `(tool_name, release_id)`: revision, policy_version, policy text, `base`
  (SHA-256 of the canonical definition, limits and inspection it was validated against,
  `release.Base`), state, author, reviewer, validation report and its hash, timestamps. The
  database refuses a second release of a tool in SHADOW or in ACTIVE.
- `policy_activations` PK `(tool_name, seq)`: release_id, activated_by, reason, activated_at.
- `policy_versions` PK `(tool_name, policy_version)`: `current_since` and `beats`, see below.
- `policy_shadow_stats` PK `(tool_name, release_id, hour, active_decision, shadow_decision)`: count.

States: `DRAFT -> VALIDATED -> SHADOW -> APPROVED -> ACTIVE -> RETIRED`, plus `REJECTED`,
which everything before ACTIVE can become, with a reason. SHADOW may be skipped only with a
reason, which is audited. A changed text is a new release. A release can be validated again:
in SHADOW it stays there, since a shadow may run for longer than a validation is good for; an
APPROVED one goes back to VALIDATED, because people approved another report.
`release.Next` and `release.Apply` are the only place with these rules.

- **Files.** While the head has no release, every process uses its policy file, and a changed
  file takes effect with the next start, exactly as in v0.5. After the first activation the
  database decides: a policy file that differs from the active text is ignored, and the log
  and the console say so. `action-firewall policy use-file TOOL -reason TEXT` goes back to
  the files; it is an activation like any other, with its own seq and audit event. It is a
  command only, since it has to work when serve does not start. `-by` is what the operator
  says, not an authenticated person.
- **Deployment.** The active text is compiled against the deployed definition, limits and
  inspection. If those changed and it still compiles, it is used, as an unchanged policy file
  would be, and the changed `base` is audited once. If it does not compile, serve refuses to
  start and names `policy use-file`. The audit event has an id made of tool, seq and base,
  so that it is stored once, whoever finds out first.
- **Validation** compiles the text and replays stored actions of the tool with what the row
  has of their last evaluation: facts, counters and
  usage, without approvals and waivers. The arguments are inspected again, which gives the same.
  Rows with redacted, truncated or missing input are skipped and counted by reason, never
  guessed. So are actions that are denied before any rule is asked, since they prove nothing.
  With a limit, a refused action and one that was only allowed in shadow mode are always
  skipped (`USAGE_MISSING`): they reserve nothing, so their rows have no sums (section 10).
  What a higher limit would permit therefore shows only in the rules. Whether a refused action
  met a held slot is not stored either. It is replayed as a new one, which can only report a
  change too many.
- **Which actions** (`release.Sample`). A validation looks at the former decision of the newest
  20,000 actions of the last 7 days and replays at most 2,000. Of each decision it takes the
  newest 500 first, so that thousands of allowed actions do not hide the few that were refused;
  the newest others fill the rest. The report says in `former` how many of each there were and
  how many were replayed. The former decision is estimated from the state and the reasons of the
  row (`Intent.PolicyDecision`), because the row does not keep it apart. It only guides the choice.
  An action that was refused as `DUPLICATE_ACTION` has the former decision `none`: no rule was
  asked. Otherwise a caller could push real refusals out of the sample with repetitions.
- **Time.** A validation has 30s for reading and replaying, and the evaluations of one action
  under both policies together have the time that one has in production. An action that takes
  longer is skipped as `TIMEOUT`. What is left at the end counts as `OUT_OF_TIME`, and the report
  has `out_of_time`. If the request itself ends, there is no report.
- **The report** lists loosened changes and tightened ones separately. Loosened is a weaker
  decision, or else a route, a ban on own approval or a quarantine rule that is gone. A
  quarantine counts with the routes that are asked after its release. What is both counts as
  loosened. Another reason code or notification is listed apart. Each list has its total, the
  totals by pair of decisions and up to 100 examples with action and rule ids, but no facts or
  arguments; a rare kind of change keeps an example. The report also has the unchanged actions
  by decision, the skipped ones by reason, the time range, and how the rules differ (`rules`), in words
  for somebody who does not read CEL, because stored actions never cover everything. The
  settings of `approval` in a bundle do not count: they can change without a release.
- **Tenants.** Whoever is a policy admin of one tenant writes rules for the actions of all.
  Totals always tell something about those: a rule for one name or amount shows in them whether
  there was such an action. That cannot be avoided, so `policy_admin` is a role of the whole
  installation and must be given only to people who may know this. But single actions are not
  shown: an example of another tenant has the two decisions and the kinds of what was loosened
  (`decision`, `route`, `self_approval`, `quarantine_rule`), and `restricted: true` in place of tenant, action,
  reason, rules, routes and channels. `restricted_examples` counts them. Pairs are totals and
  are not split by tenant. The report is stored in full, once, and everybody acknowledges the
  same hash; `release.ReportFor` filters it whenever it is shown. A report that cannot be read is
  not shown at all. Audit events have totals only.
- **Findings** have to be acknowledged by naming the hash of the report, the SHA-256 of
  its canonical JSON; a new validation needs a new one.
  - `LOOSENED`: replayed actions show it.
  - `RULES_LOOSENED`: the texts alone show that more may be permitted (`rules[].loosens`). A rule
    is gone (also an allow rule: a condition that fails refuses everything, and is gone with it) or has a weaker decision, a route or a ban on own approval is gone,
    the condition of a rule that is not allow is another one in any way, or an allow rule is new
    or has another condition. Whether a condition got wider is nothing that a program can tell. A
    new rule that asks for an approval or quarantines is not a finding, although no rule may have
    permitted these actions before: nothing happens without a person.
  - `PARTIAL`: the time was up, more actions were skipped than replayed, or of one former
    decision (`allow`, `approve`, `quarantine`, `deny`) less than half of those found, or of 500 if there were
    more, could be replayed. So a tool with limits,
    of which every refused action is skipped, never passes silently.
  - `NOTHING_REPLAYED`: zero actions are no proof.
- **Shadow** evaluates the release next to the active policy on the same input. It never
  changes an answer, asks nobody for anything, costs one evaluation and may lose statistics.
  It counts submissions and rechecks that were stored, in batches every 5s. Repeated actions,
  invalidated ones and evaluations that ran out of time do not count.
- **Approval** needs another policy admin than the author (`staging.SamePrincipal`). The
  validation must be younger than 24h, against the base of the process that is asked, and
  compared with the policy that is active there. Otherwise "loosened" would mean something else
  than what the approver sees.
- **Activation** by a policy admin takes the head row FOR UPDATE and stores head, activation,
  both states and the audit event in one transaction. It names the seq it replaces; another
  one is 409. An APPROVED release still needs the base and the active policy of its report.
- **Rollback** is the activation of a RETIRED release by one admin with a reason. It needs no
  second person, because it has to work at night, but the same base; otherwise it goes through
  a new draft.
- **Replicas** poll every 5s and swap their engines atomically; one request works with one
  engine from the beginning to the end. The poll is not the safety: StageIntent and
  BeginExecution first lock the head row FOR SHARE, before every other lock, and compare its
  seq with that of the engine that evaluated. If it differs nothing is stored, the process
  loads the head and evaluates again. FinishRecheck and a new evaluation do the same. So no
  action is permitted or sent under a policy that was replaced before the transaction began.
- A release that a process cannot compile makes its tool unavailable there; it never falls
  back to another policy. Submissions and reviews of the tool that need a policy get 503 `policy_unavailable`, and claims are given back.
  Repeated submissions, rejections, cancellations and the reconciliation of what was sent
  go on. `readyz` stays 200, because the process still serves its other tools, and lists the
  tool in `unavailable_tools`. A draft can be created then but not validated, since there is
  nothing to compare it with; a rollback or use-file comes first.
- A decision is repeated at most 3 times if the head moves. Then a request gets the
  retryable 503, and a claim is given back. Facts are used again unless they are too old.
- The first activation needs v0.6 in every process: v0.5 knows no head and uses its files.
- The audit events of policies form chains of the tenant `~installation`, which no caller can
  have, with the action id `policy:<tool>`.

### Which policy version is current

During a rolling restart processes with different files work side by side. If each of them
evaluated the waiting actions of the other again, they would rewrite them forever and send a
new approval request each time. So exactly one version of a tool is current: the one with the
latest `current_since`. A process with a worker writes it for its own version when it starts and when it
loads an activation, unless that version is current already. A process without one (role `api`,
or a command) never does, and never renews a sign of life: it evaluates no waiting action, and
if its version were current while the workers have other files, nobody would execute what it
permits (`firewall.Config.WithoutWorker`). So the files of the workers decide about waiting
actions. If an API process has had others for a minute, it logs a warning once: until the files are the
same, the workers evaluate again what it has decided, and it refuses to approve with 409
`policy_changed`. In a deployment with separate roles the workers go first; the other way round
the people are asked once more.

An announcement names the seq that the process has loaded, so
a slow process cannot bring back an earlier activation, and the time is always later than the
latest one of the tool, whatever its clock says. If somebody keeps the head locked, the process
starts to decide without the announcement and repeats it every 30s: only waiting actions need it.
After a deployment the new version is current, after a return to old files the old one. A process whose version is not current goes on answering submissions, as in v0.5,
but changes no waiting action that has a version it does not accept: a claim of such an action
is given back for 5s (the action stays APPROVED, its execution window goes on, and
`action.claim_returned` has the reason `POLICY_CHANGED`), an approval
or a release is refused with 409 `policy_changed`. The store checks it, too: a new version is
written to an action only if it is the current one (`ErrVersionNotCurrent`).

serve announces its versions as the last step of its start: the port is taken, the schema is
up to date (it refuses to start otherwise), the slots fit to its secrets and the releases of
all tools compile. So a process that does not start changes nothing.

The current version must not be one that no process has any more, or nobody would look after
the waiting actions: the last old pod may load an activation after all new ones, and a
deployment may be given up after one of its processes has announced itself. So there is a sign
of life:

- `policy_versions.beats` is a counter. A process whose version is current looks at it with each
  poll and adds one if it has not changed for 30s (`RenewCurrentVersion`, a conditional UPDATE
  of one row, without the head). Many processes with one version make one write in 30s together.
- A renewal waits at most 1s for its row, so that one locked row does not cost the other tools their sign.
- Another process takes over after it has seen the same current version with the same counter
  for 2 minutes, without a gap of more than 15s between two looks, all on its own monotonic
  clock. Clocks of different machines are never compared, and a process that stood still, or was
  without its database, begins to count again. It takes over with a comparison of both under the
  head lock, so only one process can win.
- Thus versions that are alive never alternate: a sign comes every 35s at the latest, and a start
  or an activation is the only other way to become current. A process that comes back after a
  pause finds another version and leaves the waiting actions alone, like any other.
- A process whose release is unusable neither renews nor takes over.
- Until somebody takes over, waiting actions of the lost version stay as they are and keep their
  deadlines. The log says that the process waits, and later that it has taken over.

A quarantine is released by a process with the current version only, or if the action has a
version that the process accepts.

### Waiting actions when the policy changes

A process with the current version evaluates a waiting action with an outdated version again,
with fresh facts and the counters and usage of its submission, without grants and without
waivers: deny -> REJECTED, allow -> goes on (PENDING_APPROVAL -> APPROVED), approve -> a new
round with the routes of the new policy, quarantine -> QUARANTINED. The row takes the new
policy_version. The event `policy.reevaluated` has both versions. This replaces
PERMIT_INVALIDATED and APPROVAL_INVALIDATED for a changed policy; a changed action hash still
gives them.

- APPROVED: at the recheck, before anything is sent. If the answer is allow the same recheck
  goes on. PENDING_APPROVAL: by a loop of its own in the worker, since it asks fact providers and
  the sweep of deadlines and leases must not wait for them. A round takes at most 100 actions of a tool and begins
  no new ones after 10s, for all tools together; the next round begins with the tool after the
  last one that had its turn. A shutdown waits for the actions that have begun, as for a recheck
  (section 4). It takes an action by
  moving its `next_run_at` ahead, which is also the time of the next try if the facts cannot be
  fetched or the worker dies. Until then the action stays as it is, and people can still decide;
  its deadline never moves. The delay is half the time since the version became current, at least
  30s and at most 10m (`ports.ReevaluationDelay`). Actions that are due again come first, then
  those that nobody has tried, both by version and then oldest first. An approval of an outdated version is refused
  with 409 `policy_changed`, stores no grant and sets `next_run_at` to now, so that the sweep
  takes the action before all untried ones.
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
  Text without a key id, as from v0.5, is checked with both. An id that is unknown, empty or
  given twice is refused without trying a key. `kid` in the claims of an approval token is
  signed; the header is not, but a changed one can only make a receiver refuse.
- The order for credentials and webhooks: the receiver gets both secrets, the gateway signs
  with the new one, the receiver drops the old one when the last credential has expired. The
  gateway only signs these, so `..._PREVIOUS` has no effect in it; it exists for receivers
  with the same settings. In the wrong order nothing is applied. The downstream answers 401:
  an execution ends in FAILED `DOWNSTREAM_REJECTED`, a query is `INDETERMINATE`, and the
  gateway logs the key id. A webhook message is dead at once (section 8) and is not sent again;
  its audit event `notification.failed` and a warning in the log, which has the key id too, say so.
- Gateway processes check the approval tokens of each other. While they restart with a new
  approval secret, those that have only the old one refuse the tokens of the others. A refused
  token leaves the event `approval.invalid_token`, and the log names a key id that is unknown. To avoid
  that, an approval secret that is set by itself can first be rolled out as `..._PREVIOUS`,
  then as the current one. This does not hold for the idempotency secret, see below.
- `executor.secret_env` in a bundle names a credential secret of its own, with
  `<name>_PREVIOUS`. Otherwise every downstream that checks credentials could forge them for
  the tools of the others. Without the key the global secret is used, as before. With it the
  tool never uses the global one, also not for queries about earlier executions, and a secret
  that equals one of the four of the gateway, current or previous, is refused at the start.
- The approval and the credential secret are derived from the idempotency secret if they are
  not set. They then rotate together with it (`keys.Resolve`): each secret of the pair derives
  its own. A `..._PREVIOUS` for a derived secret is refused while the idempotency secret rotates.
- Idempotency: a submission derives the key with both secrets, locks both slots in key order,
  treats the holder of either as the holder and takes both. The action stores the key of the
  current secret, and always keeps it, since the downstream knows it. BeginExecution checks both
  slots and takes the second one if it is free. Two processes protect each other if they have a
  secret in common. **One with only the old and one with only the new secret do not**: nothing
  they lock is the same. So the order is fixed: give all processes both secrets; when none has
  only the old one any more, rekey the slots; then drop the previous secret. All of them must run
  v0.6 before the first step.
- `idempotency_slots.key_id` names the newest secret with which the holder of the slot can be
  found, which need not be the one that gives the key of the slot. A process with both secrets
  marks both slots with the current one. So the slots with another id are those that the current
  secret alone would miss. Whether a slot blocks follows from the state of its holder, as
  before, so a release writes neither of the two.
- The previous idempotency secret may be dropped only after `action-firewall secrets
  rekey-slots`. It derives the new key of every old slot from the stored action, checks first
  that the slot is known, points the new slot at the same action and marks the
  old one. A slot is known if the old secret gives its key. After several rotations neither secret
  does, since an action keeps the key of its submission. Then the slot is known if the one that
  the previous (or already the current) secret gives has the same holder, and all slots of the
  action are marked. Serve looks at slots in the same way. A slot whose holder does not block any more is only marked. It can
  be interrupted, repeated and run next to live traffic, and ends with a count of what it could
  not convert (exit code 1). Such a slot (`NO_KEY`) belongs to an action whose key arguments or
  scope have changed in the definition: keep the previous secret until the action no longer
  blocks, or change the definition only after a rotation. Serve refuses to start if there are slots of an unknown key id,
  unless ACTION_FIREWALL_ALLOW_ORPHANED_SLOTS=true. That also keeps a process with only the new
  secret from starting too early. Slots from before v0.6 have no
  key id and nobody can prove which secret made them, since the key arguments may have changed
  too. Serve tries the newest 20 and only warns if neither secret gives their key.
  rekey-slots converts them like the others. It needs the files and variables of serve,
  since keys are derived from definitions. Exit code 1 means that slots are left, 2 that it
  did not finish.
- Serve logs which key ids it uses, never a secret. Placeholders are refused as previous
  secrets, too. Demo mode has no exception: whoever loses its stored secrets needs a new
  database or ACTION_FIREWALL_ALLOW_ORPHANED_SLOTS.

### Sign-in with OIDC

`ACTION_FIREWALL_OIDC_CONFIG` names a YAML file with a list of issuers: `issuer`, `audience`,
`algorithms` (RS256, ES256 only), optional `jwks_url`, `clock_skew` (default 30s, at most 60s),
`callers` (tenant or tenant_claim, principal_claim, principal_type, agent_claim, subject_claim),
`approvers` (tenant or tenant_claim, principal_claim, roles_claim, roles: {name: {routes,
policy_admin}}) and optional `required_amr`. Unknown keys are errors, like in a bundle.

- Signature, key id, `iss`, `aud`, `exp`, `nbf` and `iat` are checked. `none`, HMAC and every
  algorithm that is not listed are refused before a key is looked up; a key is used only with
  its own type. `exp` and `iat` are required. A token over 16 KiB, a repeated JSON key, a header
  with `jku`, `x5u`, `jwk`, `x5c` or `crit` and a `typ` other than JWT or at+jwt are refused. A token counts for one use only: the audience of callers and that of approvers
  differ, or serve refuses to start. So a caller cannot approve with the own token. An entry has
  either `callers` or `approvers`; an issuer that serves both is listed twice, with the same
  `jwks_url`. A token with more than one audience is refused, since the other receivers have it, too.
- JWKS come over https only (http for loopback), of bounded size and time, without redirects to
  another host. They are cached, fetched again for an unknown key id at most every 30s, and
  kept for at most 24h while the issuer does not answer. They are also fetched again when they
  are older than 10 minutes, so that a withdrawn key does not count for long. Without `jwks_url`
  the discovery document names it. RSA keys have 2048 to 8192 bits, EC keys are P-256. A key id
  that the set has twice counts for no key.
- A token needs every configured claim: without its agent it would have the rights of the actor.
  An approver needs a configured role, because whoever signs in can read the actions of the
  tenant. `required_amr` lists methods that all have to be there. An id from the claim `email`
  needs `email_verified: true`. Claims are found by their name at the top level only.
- `principal_type` is `user` and `subject_type` (only with `subject_claim`) is `subject` if they are
  not given. Both are part of the keys of usage limits: whoever moves from static tokens names the
  types of those, or the limits of these people start at zero. `subject_claim` should hold the same
  kind of id as `principal_claim`, or nobody notices that a subject approves.
- One issuer uses the same principal_claim for callers and approvers. Otherwise nobody could
  tell that a requester approves the own action. Two issuers of one tenant share its ids: the
  same id is the same person. The release notes say so.
- Static tokens go on working next to it, and their maps may be missing for a use that an issuer
  covers. serve refuses the setting together with demo mode, whose tokens are public. A worker
  does not read the file, since it answers nobody.
- An error at the start names the file and the field, never a value of the file.
- An id that no column can hold is refused, never cut.
  Tenants and callers are identifiers as in an envelope (`[a-zA-Z0-9_.:-]`, at most 128), so an
  e-mail address cannot be a caller. An approver may have any 128 visible characters.
- A refused token is logged with the issuer and the reason, each once a minute, and never with
  anything from the token.
- `sign_in` in an entry for approvers (`name`, `client_id`, `client_secret_env`, `scopes`, `token`) puts a
  button into the console: authorization code flow with PKCE. The gateway asks the token endpoint, so that the
  client secret stays with it and the provider needs no CORS, but it keeps nothing: `POST
  /api/v1/sign-in/start` returns the address, `state` and `verifier`, the tab keeps them in
  `sessionStorage`, and `finish` takes them back with the code. So any process can answer any step.
  An answer whose `state` this tab has not asked for is refused before it reaches the gateway. `iss`
  (RFC 9207) is compared if it is there, and demanded if the provider announces it.
- The token of a sign-in is checked like that of every request, for exactly the entry of the button. The
  refresh token stays in the tab, too, and `POST /api/v1/sign-in/renew` exchanges it. Whoever has it can get
  tokens as long as the provider permits, no longer than with a session there; without it people would sign in
  again every few minutes, or providers would be set to long tokens, which nobody can withdraw.
- These endpoints work without a credential, so at most 16 requests of them wait for a provider at the same
  time, and their answers have a fixed code: `sign_in_failed`, `no_access`, `second_factor_required`,
  `sign_in_unavailable`, `too_many_sign_ins`. Requests to the token endpoint follow no redirect.
- Signing out forgets the tokens of the tab, and the next sign-in in this browser asks with `prompt=login`.
  Approvals are bound to persons, so the next one at the computer must not become the last one with one click.
- Migration 008 widens the columns of approvers, reviewers and resolvers to utf8mb4, 128
  characters (section 6).

### Audit anchors

Hash chains show a changed event, but not a chain that was cut at its end or removed. So a
worker job, one at a time through a row lock, closes every full hour 10 minutes later. Its root
is the SHA-256 of

    action-firewall/anchor/v1 LF <previous root> LF <hour, RFC 3339, UTC> LF
    <tenant> TAB <action> TAB <last seq> TAB <last hash> LF      (one per chain)

with the chains sorted by the bytes of tenant and action, and 64 zeros before the first root. An
anchor has a line for every chain with an event that no earlier anchor covers, that is, one with
a seq after the last anchored one of its chain. The lines are kept in `audit_anchor_chains`,
because nobody could compute an old root from chains that have grown since, nor say which chain
is missing. An hour without events has an anchor too. Whoever is late closes the missed hours
one by one, each in its own transaction. The message to the sink is part of it.

Events that commit later than that with an older time are in the next anchor: each looks back 48
hours. The first one looks back without a limit and so covers all chains of older versions; on a
large database it takes a while, but blocks nobody. It is that of the last hour that can be
closed. An event whose time is wrong by more than 48 hours is not covered until its chain gets
another one.

Each anchor also goes to an AnchorSink: an append-only JSONL directory
(`ACTION_FIREWALL_ANCHOR_DIR`, for a WORM mount) or a signed webhook through the outbox
(`ACTION_FIREWALL_ANCHOR_WEBHOOK_URL`). Without a sink, somebody who can write to the whole
database can forge both; the log says so once. `audit verify` checks chains and anchors, and
`-anchors DIR` compares with the external copy. A missing chain, a cut end and a rewritten
chain are reported with their hour. Once a day a worker verifies what changed since the last
run, all anchors, and the events of a thirtieth of the older hours once more. It claims the row `verification` with a lease and leaves the result there,
which only the owner of the lease can do.

The copy in the directory:

- One file for each day of UTC, `anchors-YYYY-MM-DD.jsonl`, and in it one line for each hour, the JSON
  of the anchor. A line is one write to a file opened for appending. The directory has to exist: one
  that is not mounted must not be replaced by an empty one.
- The directory is behind the database after a crash or a failure, and catches up in order. A worker
  that has not closed the hour itself waits a minute before it copies it, so two workers rarely
  write the same one. If they do, the line is there twice, which is no break. Two different lines for one
  hour are one. The rest of a line after a crash stays, and the next line starts anew.
- If the last line is not an anchor of the database, nothing is written: the database was restored or
  its anchors were replaced. After a restore the operator names a new directory.
- `audit verify -anchors` calls the hours that only the copy has a break, and those that it
  lacks incomplete, except for the newest two, which may be on their way.

The webhook gets `{"event_id", "type": "audit.anchor", ...the anchor}`, signed and tried again like the
others. A message that is given up is in the audit chain `audit:anchors`; one that arrives is only counted.

The daily run reads only the events that anchors cover, so transactions that are still open cannot
look like a break. It goes on where the last one ended, but never past an hour with a break: a
changed event is reported every day, not once. An event that is changed after a run has read it, without its
hash, is found when its hour is read again: each run takes the next thirtieth of the older hours, at
least 24, and begins anew after the last one. It does not go past an hour with a break either, so from then on the
change is reported every day too, and the rest waits for `audit verify`, which reads everything. A run that was
interrupted or takes more than 5h45m stores how far it came, with the new events (`through`), the older
anchors (`rechecked`) and the older events (`reread`), and goes on there 10 minutes later; its lease is 6 hours. Anchors that are removed
at the end are noticed if a run has already seen them. Otherwise, and if somebody computes
all anchors anew, only the copy shows it.

### Metrics

`ACTION_FIREWALL_METRICS_ADDR` (off by default) serves Prometheus text on a listener of its own:
submissions and decisions by tool, actions by state and the age of the oldest waiting one,
executions with their duration, unknown results and reconciliations, expired leases, outbox
backlog and dead messages, repeated transactions, time and result of the last audit
verification, active policy release, shadow differences. No label holds a tenant, an actor or an
action. Label values are a closed set or limited in number, and all others count as `other`. Gauges
from the database are read on every scrape, next to each other and each with a time limit. One that
fails or is late is missing in the text, instead of showing an old value, and
`action_firewall_metrics_source_up{source}` is 0. `docs/operations/alerts.yml` has rules for what needs a person, and
`docs/operations/runbook.md` says what to do about each.

The engine counts through `firewall.Meter`, which knows nothing of Prometheus and counts nothing by
default. It is told after the commit, by the audit events of the change, so a transaction that is
repeated or fails counts nothing. `firewall.Service.FilesApart` says for each tool whether a
process without a worker has had another policy version than the workers for a minute.

- Every role serves them, at `/metrics` only and without a sign-in. The address must differ from that of
  the API. If it cannot be opened, the process does not start.
- An answer from the database is used for 10 seconds, also an error. A query looks at 10,000 rows at
  most and MySQL ends it after 2 seconds, so 10,000 means "or more".
- Only states that somebody has to end are counted: PENDING_APPROVAL, APPROVED, RECHECKING, EXECUTING,
  UNKNOWN and QUARANTINED.
- The tools of the process are the only values of `tool`: some names come from callers.
- Repeated transactions are runs of the same transaction after the first, for whatever reason.

### Approval operations

**Who is the same person.** `staging.SamePrincipal` decides it, and only to refuse something:
self approval, distinct approvers, a delegation to oneself. It ignores case, surrounding spaces,
invisible characters and the different Unicode forms of a letter (NFKD), so it can refuse too
much but never too little. A right is never found with it: assignee, delegator and delegate have
to be equal byte by byte, in the program and in the collations of the columns. So two spellings
neither count as two people nor have each other's rights. Letters of different alphabets that
only look alike are different; the identity provider has to prevent such names.

**Escalation.** `approval.escalate_after` and `approval.escalate_notify` (channels) in a bundle:
one message per round for an action that still waits.

- The time runs from `round_started_at`: the submission, or the check that asked for approval
  again. An approval of one of several routes and a reassignment do not start it anew. Rounds of
  older versions have no such time and count from the creation of the action.
- One transaction locks the action (`SKIP LOCKED`), sets `escalated_at` and stores the audit event
  and the messages. So several workers and one that dies at any point still make exactly one
  per round. The outbox delivers it at least once, like all messages.
- Only a new round clears `escalated_at`. An expired action is not escalated.
- The two settings are no part of the policy version nor of what a release is based on. Changing
  them alone makes no waiting action outdated: they decide nothing. They apply at once, also to
  rounds that began before, so a shorter time can remind of many actions in one sweep; a round
  that was escalated already stays that way.
- The sweep of the workers does it. The message names the open action, not who has to decide.
  It has no token. In shadow mode the channels are treated as for any other message.

**Reassignment.** An approver of a route names another approver of the same route. From then on
only that person decides this route in this round, or whoever a policy admin names. It never
gives anybody a right that they do not have.

- It belongs to the round. A new round, and so a new policy version that asks again, starts
  without it. It does not extend the approval time, and after an expiry it is only history.
- Only a policy admin can replace one. The table then has the new one, the audit chain has all.
- The requester (actor or subject) can neither reassign nor be named, whatever the policy says
  about self approval. With distinct_approvers nobody can be named who already approved another
  route of the round. A route that is granted cannot be reassigned.
- The delegate of the named person can decide as well, that of anybody else cannot.
- It limits approvals only. Every approver of the route can still reject, because that is safe.
- An approver needs the route themselves, a delegation is not enough, and cannot name themselves. A
  policy admin needs no route to name somebody, but whoever is named does, also the admin.
- Whether the named person has the route is checked then and again at the approval. If they lose it
  in between, nobody can approve the route until a policy admin names somebody else.

**Delegation.** An approver lets another person decide one of their routes for at most 14 days,
not further. The grant names both.

- It begins when it is created. It ends at `ends_at` by the clock of the process that stores the
  grant, the same clock that decides about expiries, or at once when one of the two people or a
  policy admin ends it. After either it cannot be used, and an end cannot be taken back.
- `approved_by` is whoever clicked, `on_behalf_of` the person whose right it was, with the
  `delegation_id`. Both count as used for distinct_approvers. If the requester is one of
  them, the approval is refused, also where the policy allows self approval.
- The transaction of the grant locks the delegation shared and checks tenant, route, both people
  and the time. So a grant is stored either before the end or not at all, and stays valid
  when the delegation ends later.
- Not further: the delegator of the one delegation that a grant names has to be the person who
  holds the route. The store cannot know who holds one. The gateway checks that when
  the delegation is created and, for identities from its files, again when it is used. With
  OIDC it knows the roles of a person only at sign-in, so somebody who loses a role there can
  have lent it until the delegation ends. Policy admins can end it.
- It is used only by a request that names it. The server never chooses one, so nobody uses the
  right of somebody else without knowing it.
- It lends the approval, or the rejection, of one route. Not lent are other routes, reassigning,
  releasing a quarantine, resolving an unknown result, and `*`, which is no route.

**Whom the gateway knows** (`identity.Directory`). Of static tokens it knows everybody, with the
routes of all their tokens. If approvers can sign in with OIDC there may be others. So a name
that is not known is refused without OIDC (`unknown_approver`) and accepted with it, but the answer
says `verified: false`, because a misspelled one blocks the route. For a person who is in the
files, the files decide, whatever an issuer says as well: without the route there, nobody can be
named for it or use a delegation of it. Only the own token of the person who asks is better evidence.
Whoever has a route only from OIDC while a static token of the same id lacks it cannot lend it.

Reassignments are audited in the chain of the action, delegations in the chain `delegation:<id>`
of their tenant.

### Retention

`ACTION_FIREWALL_OUTBOX_RETENTION` (default 30 days, 24h to 87600h) removes delivered messages; open and dead ones
stay. Usage windows that ended more than 40 days ago are removed, but none that an action which
still waits or is UNKNOWN has reserved in: their row has `reserved` above 0, and that is checked
under its lock. The table has only the start of a window, so all count as ended after the longest
one, 72 hours. Rows of `#submissions` are locks and stay. Both work in batches of 500 with a
pause of 100 ms, at most 200 of them every 10 minutes, in a loop of their own next to the sweep. The gateway never removes actions, slots, attempts or audit events.

## 12. Compatibility rules

| Contract | May change in place | Needs a new major |
| --- | --- | --- |
| REST / MCP | new response fields, new endpoints | meaning, removal, defaults |
| facts / exec protocol | nothing | any field change |
| bundle format | new optional keys that keep behaviour | defaults, renames |
| idempotency fields and scope | nothing | anything |
| database | new tables, nullable columns | expand / migrate / contract over three releases |
| audit events | new types and fields | hash rules (bump `format_version`) |
| package `sdk` | new functions, types, struct fields, states and codes | removal, meaning, a new method of `Ledger` |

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

## 14. The public SDK (v1.0)

Package `sdk` is for services and callers outside of this module. It imports the standard library
only, so no internal type can be in it. Its wire formats are therefore written a second time;
its tests let the real fact provider, executor, webhook sender, API and worker talk to it, and
compare the fields of every type.

- It speaks `facts/v2` and `exec/v2`. A request in `facts/v1` gets 400.
- `sdk.Executor` keeps one record per tenant and idempotency key in the `sdk.Ledger` of the
  service, first `IN_PROGRESS`, then `APPLIED` or `REFUSED`. A refused record is replaced by
  an attempt whose credential expires later, no other one is, so a late copy of a former
  attempt that a proxy sends again is not applied. The result of the service is nested in `result`, because
  fields such as `code` next to `status` would count as a failure (section 4).
- Only an explicit refusal of the service is answered as one. Every other error, a panic and a
  failing ledger give 5xx, and the record stays as it is.
- A repetition gets the receipt, also with an expired credential or under another attempt id if
  the action hash is the same. While the first one runs it gets 202. The same key with another
  hash gets 409: that action was not applied.
- The query says `NOT_APPLIED` if there is no record, or a refused one of another attempt;
  `INDETERMINATE` if another attempt is running or the key belongs to another action.
- The expiry is checked when the request arrives and again after the record is stored, and the
  context of the service ends with it. The record exists before the effect, so an effect that
  ignores the context is `IN_PROGRESS` and never `NOT_APPLIED`.

`action-firewall conformance` tries a running service with the code of the gateway. It really
applies the action and sends requests that a broken service would apply too, so it starts only
with `-this-is-a-test-system`. It prints no endpoint and no secret.
