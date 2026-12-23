# Capacity

How to find out what your installation can take, and what to change if that is not enough. There
are no figures here, because they depend mostly on the disk of your MySQL and on
your services. Measure yours.

- [What an action costs](#what-an-action-costs)
- [Load test](#load-test)
- [Reading the result](#reading-the-result)
- [What to change](#what-to-change)
- [Disk space](#disk-space)

## What an action costs

An allowed action takes at least four transactions: the submission, the claim, the commit
before it is sent, and the result. Each approval is one more. Each of them waits for the disk,
because `innodb_flush_log_at_trx_commit=1` and `sync_binlog=1` have to stay as they are (see
[Backup and restore](backup-restore.md#what-is-dangerous)). The facts are fetched twice.

Three things are bounded by design:

- **Executions at the same time:** the number of workers times `ACTION_FIREWALL_WORKER_CONCURRENCY`
  (default 8). If a service takes `d` seconds, there can be at most `workers * concurrency / d`
  executions per second. With two workers and 200ms, that is 80, less the time for facts and commits.
- **Submissions that count against the same limit:** they wait for each other, one row of the
  ledger per limit, principal and window. A limit with the dimension `tenant` puts all
  submissions of a tenant for that tool into one line.

- **The start of an execution, if API and workers are separate processes:** a worker that has nothing to do
  looks for new actions once every `ACTION_FIREWALL_WORKER_POLL` (default 1s). So with little load an action takes up to
  a second longer. A worker that is busy looks again at once, and a process with both roles does not wait at all.

Permitted actions wait at most `ACTION_FIREWALL_EXECUTION_WINDOW` (default 5m). If more arrive
than the workers finish for that long, actions end in `EXPIRED`. Nothing is executed wrongly
then, but callers have to submit again.

## Load test

`scripts/loadtest` plays many clients, an approver and the downstream. It uses the refund tool with a
daily limit per caller, submits some actions three times, two of them at the same moment, and loses some answers.
At the end it compares what the downstream has received with what the gateway says.

In containers, with a MySQL 8.4 of its own. It needs a Linux host with Docker:

```sh
bash scripts/ops-check.sh load -clients 32 -actions 10000
```

With a MySQL that you have. The database has to be empty and its name has to start with `af_load_`:

```sh
go build -o bin/ ./cmd/action-firewall ./scripts/loadtest
bin/loadtest -start bin/action-firewall -dsn 'user:password@tcp(127.0.0.1:3306)/af_load_1' \
  -apis 2 -workers 2 -clients 32 -actions 10000
```

Against a gateway that you start yourself, for example on several hosts. The first command writes a bundle and
the settings, the gateway has to run with them, and the last one is the test:

```sh
bin/loadtest -write-setup /tmp/load -backend-url http://127.0.0.1:8090
docker run --env-file /tmp/load/gateway.env -e ACTION_FIREWALL_MYSQL_DSN \
  --user "$(id -u)" -v /tmp/load/actions:/tmp/load/actions:ro ...
bin/loadtest -setup /tmp/load -gateway http://127.0.0.1:8080,http://127.0.0.1:8081 -clients 32
```

`gateway.env` is in the format of `docker run --env-file` and not a shell script. The gateway
has to see the bundles at the path that `ACTION_FIREWALL_ACTIONS_DIR` names in it. Only the user who wrote the
files can read them, hence `--user`.

The test refuses every address that is not on this machine unless you add `-allow-remote`. **Never
point it at production** or at a MySQL that others use: it fills the database, and its load is
meant to hurt. Use a new database for each run, or limits of the same day are used up already.

| Flag | Default | |
| --- | --- | --- |
| `-clients` | 16 | each starts the next action when the last one has ended |
| `-actions` | 2000 | |
| `-approvals` | 0.2 | share that needs an approval; one of ten is rejected |
| `-repeats` | 0.2 | share that is submitted three times |
| `-losses` | 0.01 | share whose answer is lost; they are `UNKNOWN` for 30 seconds |
| `-hot` | 0.1 | share that belongs to one caller, which makes submissions wait for each other |
| `-callers`, `-limit` | 50, 0 | callers and their daily limit; 0 chooses one that refuses some actions |
| `-delay` | 20ms | time that the downstream takes |
| `-worker-poll` | 1s | how often an idle worker looks for actions, only with `-start` |
| `-json` | | the report as JSON |

## Reading the result

- **PROBLEM lines** and exit code 1 are never a question of capacity. An action was
  sent twice or without an approval, a limit was exceeded, a state is wrong or an audit chain is broken.
  Keep the logs and report it. A line `has no final state` alone can also mean that the test waited too short (`-settle`).
- **failed or expired** counts actions that were permitted but never sent, because the gateway or its
  database stood still for about ten seconds, or no worker had time before the deadline. Nothing has happened then, and
  the caller can submit them again; what a repetition has executed is not counted here. It should be 0.
- **Exit code 2:** the test could not be done, and shows nothing.
- **submit** is the time to the commit of a submission, with the first request for facts.
- **approve** is the time to the commit of an approval.
- **permit to result** is the time in the queue plus the recheck and the execution. If it grows with the clients
  while *submit* does not, the workers are the bottleneck. With few clients it is about a second,
  because all of them wait for the next look of an idle worker. Then *actions/s* is hardly more than the number of
  clients and says nothing about the capacity.
- **lock waits** are normal with `-hot` and with repeated submissions. Compare the time all together with
  the duration of the test times the clients. Deadlocks are repeated by the gateway, a few do no
  harm. The counters are those of the whole MySQL server.
- **calls tried again** should be 0. Each is an error that a client has seen.

Raise `-clients` step by step, 8, 16, 32, 64, with a new database each time. The capacity is
where *actions/s* stops growing. Beyond that only the latency grows. Plan with half of it, so that
a lost host or a slow service does not become an outage.

The wait for lost answers (`-losses`) comes after the measured time and does not lower
*actions/s*.

## What to change

| You see | Change |
| --- | --- |
| *permit to result* grows, the CPUs and MySQL are idle | more workers, or a higher `ACTION_FIREWALL_WORKER_CONCURRENCY`, if your services can take it |
| *permit to result* is up to a second, but only with little load | a shorter `ACTION_FIREWALL_WORKER_POLL`, at least `100ms`. It costs a few more small queries |
| *submit* grows, MySQL waits for its disk | a disk with faster commits. More gateway processes do not help |
| *submit* grows, many lock waits | limits with a narrower dimension, `actor` instead of `tenant`; shorter answers of the fact endpoint do not help here |
| *submit* is slow from the start | the fact endpoint: it is asked during the submission |
| MySQL reads from disk | `innodb_buffer_pool_size` |
| errors `Too many connections` | `max_connections`. An API process uses up to 16 connections, one with a worker 16 plus its concurrency |

API and workers can be scaled separately (`-role api`, `-role worker`). Two of each are the least for
an installation that has to survive the loss of a host.

## Disk space

The gateway never removes actions, slots, attempts or audit events. The database
therefore grows with every action, by several rows and mostly by the audit log. Measure it after a load test or
in your installation:

```sql
SELECT table_name, table_rows, ROUND((data_length + index_length) / 1048576) AS mb
FROM information_schema.tables WHERE table_schema = DATABASE() ORDER BY data_length + index_length DESC;
```

Divide by the number of actions and multiply by those of the years that you have to keep. Add the
binary log for the time between two backups.
