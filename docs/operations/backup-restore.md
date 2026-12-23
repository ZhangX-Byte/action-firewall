# Backup and restore

How to save the gateway, how to bring it back, and how to prevent that a restored gateway
executes actions a second time. The rules behind it are in
[ADR 0001](../adr/0001-upgrade-to-v1.md).

**If you are here because the database was lost:** keep every gateway process stopped and go to
[After a restore](#after-a-restore). Do not start a worker first.

- [What is dangerous](#what-is-dangerous)
- [What to back up](#what-to-back-up)
- [Backup with mysqldump](#backup-with-mysqldump)
- [Backup by a physical copy](#backup-by-a-physical-copy)
- [Restore](#restore)
- [After a restore](#after-a-restore)
- [Tools without a query endpoint](#tools-without-a-query-endpoint)
- [Rehearse it](#rehearse-it)

## What is dangerous

The gateway executes an action at most once because the database remembers it. A restored
database has forgotten everything since the backup, but your services have not:

| After the backup | The restored gateway |
| --- | --- |
| a waiting action was approved or executed | shows it as waiting and would execute it again |
| an action was submitted and executed | does not know it. If the client repeats it, it is new |
| an action was rejected or cancelled | shows it as waiting. Somebody could approve it now |
| amounts were spent | has sums that are too low, so limits allow too much until their window ends |
| a policy release was activated | uses the rules from before |
| a delegation or another right was ended | may have it again |

The same is true when you fail over to a replica that was behind, or go back to a snapshot of a
virtual machine. Treat both as a restore.

Two settings of MySQL decide whether a mere crash of its host belongs here, too. Keep them at
their defaults, `innodb_flush_log_at_trx_commit=1` and `sync_binlog=1`. Otherwise the last
second of commits may be missing after a power failure, and with it the note that an action was
about to be sent.

## What to back up

| What | Why | How often |
| --- | --- | --- |
| The database of the gateway, all tables | actions, idempotency slots, approvals, attempts, usage, audit log, policy releases | at least daily, and the binary log all the time |
| The secrets: `ACTION_FIREWALL_IDEMPOTENCY_SECRET`, `..._APPROVAL_SECRET`, `..._CREDENTIAL_SECRET`, `..._WEBHOOK_SECRET`, those of `executor.secret_env`, and each `..._PREVIOUS` in use | without the idempotency secret the database protects nothing: every key changes | at every change, in a vault, never next to the database backup |
| Caller and approver tokens, the OIDC file, the other settings | nobody could sign in | at every change |
| The bundles or the policy and definition files | the rules, limits and endpoints | in version control |
| The external audit anchors (`ACTION_FIREWALL_ANCHOR_DIR` or what your receiver stores) | they show what a restored database has lost, and that nobody has changed the rest | they are the second copy. Keep them on another system |
| The JSONL copy of the audit log, if you use it | tells what happened after the backup | ship it to another host continuously |

**Make a full backup right after a rotation of the idempotency secret.** If you had to go back
to before it, the actions executed since then would have keys of two secrets, and no setting
finds both.

## Backup with mysqldump

The dump is consistent and does not block the gateway. It needs an account with `SELECT`,
`SHOW VIEW`, `TRIGGER` and, for the position in the binary log, `RELOAD` and
`REPLICATION CLIENT`. Put the password into an option file that only you can read.

```sh
mysqldump --defaults-extra-file=backup.cnf \
  --single-transaction --quick --hex-blob --no-tablespaces \
  --set-gtid-purged=OFF --default-character-set=utf8mb4 \
  --source-data=2 action_firewall > action_firewall.sql
tail -1 action_firewall.sql     # -- Dump completed on ...
```

- Without the last line the dump is cut off and worthless.
- `--source-data=2` writes the position of the binary log into a comment at the top. You need it
  to go beyond the backup. It takes a global read lock for a moment.
- Do not run migrations during a dump: `--single-transaction` does not protect against changes of tables.
- Encrypt the file. It contains the arguments of all actions.

For a point in time, MySQL has to write a binary log (the default since 8.0) and keep it
longer than the time between two backups (`binlog_expire_logs_seconds`). Copy it to another host
continuously, or it is lost together with the database:

```sh
mysqlbinlog --defaults-extra-file=backup.cnf --read-from-remote-server --host=db \
  --raw --stop-never binlog.000042
```

The smaller that gap, the less work after a restore. This is worth more than frequent dumps.

The Docker images of MySQL have `mysqldump`, but no `mysqlbinlog`. It is in the package `mysql-community-client` of
the same version. Install it where you would restore, before you need it.

## Backup by a physical copy

Faster for large databases. Every way is fine that gives a consistent copy:

- Percona XtraBackup or MySQL Enterprise Backup, while MySQL runs;
- `CLONE LOCAL DATA DIRECTORY = '...'` with the clone plugin, while MySQL runs;
- an atomic snapshot of the one volume that holds the data **and** the InnoDB logs;
- a copy of the data directory after MySQL was stopped (`innodb_fast_shutdown=0` if the copy is
  for another version).

**Never copy the files of a running MySQL with `cp`, `rsync` or `docker cp`.** The result often
starts and is still damaged. A physical copy contains the whole server, with all databases and
accounts, and needs the same MySQL series. Note the position of the binary log with it:
XtraBackup writes it to `xtrabackup_binlog_info`. After a clone it is in
`performance_schema.clone_status` of the server that you start on the copy; the original shows none.

## Restore

1. **Stop all gateway processes**, API and workers, also on hosts that seem to be gone, and take
   care that nothing starts them again (a supervisor, a deployment, a scheduled job). A gateway
   that still reaches the old database while a second one works with the new one executes
   actions twice.
2. **Note the time**, and keep the damaged database if any of it is left. What can still be read
   there tells you what happened after the backup.
3. **Restore into an empty database.**

   ```sh
   mysql -e 'CREATE DATABASE action_firewall CHARACTER SET utf8mb4 COLLATE utf8mb4_bin'
   mysql --binary-mode --default-character-set=utf8mb4 action_firewall < action_firewall.sql
   ```

4. **Apply the binary log** from the position in the dump. Go as far as you can: every event you
   apply is an action that you do not have to look at later. Stop only before the
   statement that did the damage, for example a `DROP`.

   ```sh
   grep -m1 -E 'SOURCE_LOG_FILE|MASTER_LOG_FILE' action_firewall.sql
   # find the damage
   mysqlbinlog --base64-output=DECODE-ROWS -v binlog.000043 | less
   # one command with all files, in order; the start belongs to the first, the end to the last
   mysqlbinlog --skip-gtids --database=action_firewall \
     --start-position=<from the dump> --stop-position=<before the damage> \
     binlog.000042 binlog.000043 | mysql --binary-mode action_firewall
   ```

   `--stop-datetime` is less exact and uses the time zone of the machine you are on.
5. **Complete the schema** with the version that you will start: `action-firewall migrate`. It
   changes nothing if there is nothing to do.

You have now a database of an earlier moment. Call that moment **T**: the end of the
binary log that you applied, or the start of the dump. Go on below.

## After a restore

The order matters. Up to step 6 nothing can be executed.

1. **Wait** until no request of the old gateway can arrive any more: `ACTION_FIREWALL_CREDENTIAL_TTL`
   plus 30 seconds after the last old process has stopped (90 seconds by default), or longer if a
   service works on requests for longer than that. Otherwise a service could say "never seen"
   about a request that is still on its way.

2. **Use the same secrets as at the moment of the loss.** `serve` refuses to start if the database
   has slots of an idempotency secret that it does not know. Never answer that with
   `ACTION_FIREWALL_ALLOW_ORPHANED_SLOTS=true` here. If the idempotency secret was rotated after
   T, the settings need both secrets; actions executed between T and the rotation then have a key
   that the question in step 6 does not find. Go through them by hand in step 5, before any worker starts.

3. **Check the audit log** of the restored database:

   ```sh
   action-firewall audit verify
   ```

   It has to end with exit code 0. With external anchors, compare them, too (`-anchors DIR`): hours up to T
   have to match, and those after T are missing, which is what you expect: that alone makes the command end with 1. Keep the
   external anchors as they are, as evidence, and let the gateway write into a new directory
   from now on.

4. **Paused start: only the API, and closed to callers.** Start `serve -role api` and no worker. It
   answers, shows and records decisions, but executes nothing. Block `/v1`, `/v2` and `/mcp` at your proxy for
   now, so that only the console is reachable. Then compare with what you know from
   after T:

   - **Rules.** Was a policy release activated after T? The console shows the active one. Activate
     the right one again, or let the tool use its file with `action-firewall policy use-file`.
   - **Rights.** Were tokens, delegations or approvers withdrawn after T?
   - **Limits.** The sums of the current day or hour lack everything since T. If a limit protects
     money, use stricter rules until its window has ended.

5. **Go through the actions that wait.** These would be executed, or could be approved:

   ```sql
   SELECT tenant_id, action_id, tool_name, state, idempotency_key, expires_at
   FROM action_intents
   WHERE state IN ('APPROVED', 'RECHECKING', 'EXECUTING', 'UNKNOWN', 'PENDING_APPROVAL', 'QUARANTINED')
   ORDER BY tool_name, created_at;
   ```

   Look for each of them in the service, by its idempotency key, and in the copy of the audit
   log. Tell the approvers that decisions made after T are lost, **also their rejections**.
   Do not reject or cancel an action because it was executed already: that frees its slot, and it
   can be submitted again. Leave it to the next step.

6. **Start the workers with the question before every execution:**

   ```sh
   ACTION_FIREWALL_ASK_FIRST=true
   ```

   A worker then asks the query endpoint of the service about the idempotency key before it sends
   anything. This covers the actions that wait in the database and those that clients submit again.

   | Answer | What happens |
   | --- | --- |
   | `NOT_APPLIED` | the action is executed as usual |
   | anything else, or no answer | nothing is sent. The action becomes `UNKNOWN` with a reason `ASKED_FIRST_...` and keeps blocking its repetition |

   The reconciler asks again after 30 seconds and settles what the service answers clearly. The
   rest waits for a person: look it up in the service and use *Resolve* in the console, with
   the receipt as evidence. `SUCCEEDED` if it was executed, `NOT_APPLIED` only if you are sure
   that it was not.

   *Check:* every worker has logged `asks the downstream before every execution`. An older
   version ignores the setting silently.

7. **Open the API to callers again.** Clients repeat what they had no answer for, and may do that
   safely now. An action id from after T is unknown to the gateway (404). The client has to submit the action
   again, with the same arguments, and gets a new id.

8. **Receivers of webhooks** get messages again that were delivered after T. They have the same
   event id, which receivers have to check anyway. An action that is submitted again has new ids.

9. **Remove the setting** when both are true:

   - no action from before the restore is left in the states of step 5, and
   - no client can still repeat an action from between T and the loss. Think of queues, scheduled jobs and
     people with an open form.

   If you are not sure, leave it on. It costs one more request per execution. Then make a full
   backup.

The question is only as good as the answer. The query endpoint has to look for the
**idempotency key**, not only for the attempt id, which is a new one. A service that answers
`NOT_APPLIED` because it has never seen the attempt, although the key was applied, makes the
gateway send the action again. Test yours: execute an action, then ask with the same key and
another `attempt_id`. The answer has to be `APPLIED` or `INDETERMINATE`. The last protection is
the service itself: it must answer a repeated `Idempotency-Key` with the first receipt and do nothing.

## Tools without a query endpoint

Nobody can be asked about them, so `serve` refuses to start with `ACTION_FIREWALL_ASK_FIRST`.
Take their bundles out of the actions directory for the start of all processes. Submissions for
them are then refused, and a worker puts their waiting actions into quarantine instead of
executing them.

Compare the list of step 5 and the records of the service for the time after T by hand. When that is
done and no client can repeat an old action, put the bundle back. Close what was
executed in the quarantine view and execute nothing from it that you have not looked up.

If the service follows the rule about a repeated `Idempotency-Key`, a repetition does no harm. If you
do not know whether it does, assume that it does not.

## Rehearse it

A backup that was never restored is a hope. Rehearse with your own backup files in a separate
MySQL at least twice a year, with the workers off, and measure how long it takes.

This rehearses the procedure itself with an empty database, the demo backend and real
gateway processes. It needs a Linux host with Docker:

```sh
bash scripts/ops-check.sh restore
```

It executes actions, makes a dump, executes more, drops the database, restores it and goes
through the steps above, first with the dump only, then to a point in time with the
binary log. At the end it checks that the downstream was asked to do each action exactly once. The third
part leaves out `ACTION_FIREWALL_ASK_FIRST` and has to show that actions are sent
twice then.

Against a MySQL that you give it, with `mysqldump`, `mysql` and `mysqlbinlog` in the path. The
database has to be empty, its name has to start with `af_rehearse_`, and it is **dropped**:

```sh
go build -o bin/ ./cmd/action-firewall ./scripts/rehearse-restore
bin/rehearse-restore -program bin/action-firewall \
  -dsn 'user:password@tcp(127.0.0.1:3306)/af_rehearse_1' [-point-in-time]
```
