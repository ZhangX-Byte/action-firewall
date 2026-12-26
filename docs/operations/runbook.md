# Runbook

What to do when an alert of [alerts.yml](alerts.yml) fires. Each section has the name of its
alert. The rules behind the gateway are in [ADR 0001](../adr/0001-upgrade-to-v1.md).

Three things are true in every case:

- **Never execute an action by hand and submit it again.** An action whose result nobody knows
  blocks its repetition on purpose.
- **Do not change rows in the database.** The states, the slots and the audit log fit together, and
  the next verification of the audit log reports what you did.
- An API process without a worker answers and records, but executes nothing. That is a safe state
  to be in while you look.

Metrics are off until `ACTION_FIREWALL_METRICS_ADDR` is set. The address has no sign-in: let only the
monitoring reach it. The numbers have no tenants, people or actions; look those up in the console.

## ActionFirewallDown

A process does not answer the monitoring.

1. Look at its log. `serve` ends at the start with the name of the setting or file that is wrong.
2. "the database schema is not up to date": run `action-firewall migrate`.
3. "orphaned slots" or a key id that is unknown: a secret was changed in the wrong order. Do not set
   `ACTION_FIREWALL_ALLOW_ORPHANED_SLOTS`; go to [rotate-secrets.md](rotate-secrets.md).
4. If only the metrics are gone, `/healthz` of the process answers: check the address and the network.

Actions that this process was executing become `UNKNOWN` after a while and are asked about.

## ActionFirewallMetricsMissing

The process cannot read some numbers from the database in time. Other alerts are blind meanwhile.

1. `/readyz` of the process says whether it reaches the database at all.
2. If it does, the database is slow. Look for long transactions
   (`SELECT * FROM information_schema.innodb_trx ORDER BY trx_started`) and at the load of its host.

The queries look at 10,000 rows at most, and at most every 10 seconds for each process.

## ActionFirewallNobodyExecutes

A permitted action waits. It expires after `ACTION_FIREWALL_EXECUTION_WINDOW` (5 minutes) and
has to be submitted again then.

1. Is a process with `--role=worker` or `--role=all` running? Is it ready?
2. Its log has "could not claim work" if the database refuses it.
3. All slots may be busy with a slow service: compare `action_firewall_execution_duration_seconds`.
   Raise `ACTION_FIREWALL_WORKER_CONCURRENCY` only if the service can take it.
4. After an update with changed policy files, workers of the old version leave the actions to those of
   the new one. Is one of those running?

## ActionFirewallLeasesExpire

Workers have begun something and not finished it: they were killed, lost the database or were
stopped for too long.

- `recheck`: nothing was sent. The action is tried again and goes into quarantine after five times.
- `execution`: the request may have arrived. The action is `UNKNOWN` and is asked about.

1. Did a deployment kill processes too early? A supervisor has to wait as long as the log says at
   the start (`stop_grace_period`).
2. Look for processes that run out of memory, and for facts endpoints that hang.

## ActionFirewallUnknownResults

A service did not answer clearly several times.

1. Is the service up? Is it slower than `ACTION_FIREWALL_EXECUTION_TIMEOUT`?
2. Nothing is sent twice. The gateway asks the query endpoint after 30 seconds and up to 10 times.
3. If the service stays down, stop the workers. Actions then expire instead of ending as unknown.

## ActionFirewallUnknownWaits

The gateway could not find out what became of an action. A person has to.

1. Open the action in the console (state `UNKNOWN`). It has the idempotency key and the attempt.
2. Look the key up **in the service itself**, not in its log.
3. *Resolve* with the receipt or the ticket as evidence: `SUCCEEDED` if it was applied, `FAILED`
   if it was tried and must not be repeated, `NOT_APPLIED` only if it is certain that it had no
   effect. That one lets it be submitted again.
4. If this happens often, the service needs a query endpoint
   ([action-bundles.md](../action-bundles.md)). `action-firewall conformance` tests it.

## ActionFirewallQuarantineWaits

A rule has stopped an action and nobody has looked at it for a day. Open it in the console. Release it
or close it, with a reason. It blocks its repetition until then.

## ActionFirewallActionsExpire

- Waiting for approval: do the approvers get their messages? See
  [ActionFirewallMessagesWait](#actionfirewallmessageswait). Is somebody away? They can delegate, and a
  policy admin can reassign. `approval.escalate_after` in the bundle reminds in time.
- Permitted, but not executed: see [ActionFirewallNobodyExecutes](#actionfirewallnobodyexecutes).

## ActionFirewallMessagesWait

A receiver does not accept messages, or no worker delivers them. The gateway tries 12 times in
about 70 minutes.

1. Is a worker running?
2. `last_error` in `outbox_events` has the reason, for example `timeout` or `http_status_503`. It never
   contains the address.
3. `no_receiver_configured`: the processes have different settings.
4. No `last_error` and `attempts` is 0: no running worker knows the `kind`. It comes from a newer version, or
   it is `anchor` and `ACTION_FIREWALL_ANCHOR_WEBHOOK_URL` is not set any more.
5. Each worker delivers 4 messages of a kind at the same time, and one that hangs takes a place for up to 15
   seconds. Many messages of one kind wait then, but not those of the others.

Approvals are possible in the console meanwhile.

## ActionFirewallMessagesDead

The gateway has given up a message: 12 failed tries, or an answer such as 401 or 404 that means
that another try would not help. It is not sent again.

1. The log has "gives up a message" with the reason and the key id. 401 after a rotation: the receiver
   does not know the new secret ([rotate-secrets.md](rotate-secrets.md)).
2. `approval`: tell the approvers; the action still waits in the console.
3. `result`: the receiver can read the state with `GET /v2/actions/{id}`.
4. `anchor`: the receiver lacks an hour. The next anchor names the root of the missing one as
   `previous_root`, so its chain can still be checked.

## ActionFirewallTransactionsRepeat

Transactions wait for each other. Single ones are normal and harmless: they run again.

1. Many submissions for the same person, tool and limit take turns. Is one caller in a loop?
2. Look for a transaction that is open for long, such as a backup or a tool of a person.
3. [capacity.md](capacity.md) says how to measure what the installation can take.

## ActionFirewallPolicyUnavailable

The process cannot use the policy release that was activated, and refuses the actions of the tool.
The log says why: usually its files define other arguments, facts or limits than the release needs.

1. Were new files deployed to only some of the processes? Finish it or take it back.
2. Otherwise publish a release that fits, or go back to the file:
   `action-firewall policy use-file TOOL -reason "..."`.

## ActionFirewallPolicyBehind

The process has not loaded the last activation. It cannot decide with the old one, because the
database refuses that, but its answers are slow or fail. If its log has database errors, treat those.
Otherwise restart it.

## ActionFirewallFilesApart

An API process has another policy or definition file for the tool than the workers. During a deployment
that is normal for some minutes. Afterwards somebody has updated only one of them: compare the images
or `ACTION_FIREWALL_ACTIONS_DIR` of the processes, and give all of them the same files.

## ActionFirewallAuditBroken

The daily verification found that audit events were changed or are gone. **Treat it as an attack until
you know better.**

1. Do not repair anything. Make a copy of the database and of the external anchors.
2. Run it by hand, with the external copy if you have one:

   ```sh
   action-firewall audit verify -anchors /mnt/worm/action-firewall-anchors
   ```

   | It says | Meaning |
   | --- | --- |
   | `edited_payload`, `wrong_link`, `gap`, `reorder` | an event of this chain was changed or taken out |
   | was cut | the last events of an action are gone |
   | is gone | the whole history of an action is gone |
   | was written anew | the chain is consistent, but not the one from that hour |
   | the audit anchor(s) ... gone, does not continue, does not fit | somebody changed the anchors, too |
   | only the copy has it, the copy has another one | the anchors in the database were replaced |

3. When the anchor was made, 10 minutes after the end of its hour, the events were still there, so it happened
   later. [Audit anchors](audit-anchors.md#if-something-is-wrong) says how to narrow it down.
   Compare with the binary log of MySQL and with who had write access.
4. After a **restore** the anchors after the moment of the backup are only in the copy. That is
   expected; see [backup-restore.md](backup-restore.md). Give the gateway a new, empty directory then.

The alert stays, because a broken chain cannot become whole again: every daily run reports it anew.
When the case is closed, silence it with a reference to your report, and watch
`action_firewall_audit_breaks` for a higher number.

## ActionFirewallAuditNotVerified

The verification did not get to its end, or no worker has started it.

1. The log of the workers has "has verified the audit log" with `complete=false`, or the error.
2. A run that was interrupted goes on 10 minutes later. One whose process was killed begins again
   after 6 hours.
3. The first run on a large database reads the whole audit log and may need hours.

## ActionFirewallAuditNeverVerified

Like [ActionFirewallAuditNotVerified](#actionfirewallauditnotverified). It begins after the first
anchor, so look at [ActionFirewallAnchorsLate](#actionfirewallanchorslate) first. A worker of a version
before 0.6 does neither.

## ActionFirewallAnchorsLate

Every hour gets an anchor 10 minutes after its end. Now some are missing. Events are not lost: the
missed hours are closed in order as soon as it works again. But until then nobody would notice that a
new chain is removed.

1. Is a worker running?
2. The log has "job failed" with `job=anchors`.
3. The very first anchor covers all older events and takes a while on a large database.

## ActionFirewallJobsFail

- `anchors`: the anchors, or their copy. "anchors of another history": the database was restored,
  or its anchors were replaced. If it was not restored, go to
  [ActionFirewallAuditBroken](#actionfirewallauditbroken). If it was, keep the directory as evidence and
  name an empty one. Other reasons: the directory is not mounted, full or not writable.
- `verification`: see [ActionFirewallAuditNotVerified](#actionfirewallauditnotverified).
- `retention`: old rows are not removed. That does no harm for days, but the tables grow.

## ActionFirewallWatchEvalErrors

One or more Watch rules failed while evaluating initial submissions (for example `evaluation_error`,
`rule_cost_exceeded`, `total_cost_exceeded`, `timeout`, `panic` or `invalid_arguments`). Business
decisions and approvals are unaffected, because Watch rules never alter business verdicts.

1. Search the audit log for `action.evaluated` events with `details.watch_errors` to identify the
   failing `watch_id` and reason code.
2. Run Dual-Track Replay Diff in `/policies` (Watch Rules) to fix or simplify the Watch condition,
   or revert to the deployed bundle file with `action-firewall watch use-file`.

## ActionFirewallWatchMaterializeBacklog

Pending `watch_materialize` seeds in `action_firewall_watch_materialize_open` are accumulating.
Business actions continue committing normally; Watch alerts are deferred until workers recover.

1. Check worker health and database connectivity to the `action_alerts` and `alert_deliveries` tables.
2. Confirm `010_watch_alerts_mysql.sql` has been applied and workers run `v1.3.0` or newer.
3. Once storage recovers, workers drain seeds automatically with bounded backoff; run
   `action-firewall watch reconcile -tenant <tenant_id>` if historical audit compensation is needed.
