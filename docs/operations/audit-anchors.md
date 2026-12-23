# Audit anchors

How to notice that somebody has removed or rewritten part of the audit log, even somebody who can
change the whole database. The format and the reasons are in
[ADR 0001, section 11](../adr/0001-upgrade-to-v1.md#audit-anchors).

- [What they show](#what-they-show)
- [Keep a copy outside](#keep-a-copy-outside)
- [Verify](#verify)
- [If something is wrong](#if-something-is-wrong)
- [What they cannot show](#what-they-cannot-show)

## What they show

The events of each action form a chain of hashes. A changed event breaks its chain. But a chain
that was cut at its end or removed as a whole looks fine, and so does one that was computed anew.

So a worker closes every full hour ten minutes after its end. An **anchor** is one hash over the last event of
every chain that has grown, and over the anchor before. If one event of that hour is missing or
different later, it does not fit the anchor any more. And whoever changes an anchor has to change all that came after it.

This needs no setting. The first anchor is made within minutes after the upgrade and covers all
older chains, which can take a while on a large database but blocks nobody. If no worker
runs, the missing hours are closed later, one by one.

## Keep a copy outside

**Anchors in the database alone protect against mistakes, not against somebody who can write to the whole
database:** that person can compute them anew, too. Without a copy outside, the log says so once at the start.

**A directory.** It gets a file for each day (UTC), `anchors-2026-12-22.jsonl`, with a line of JSON for each
anchor. It has to exist: `serve` does not create it, because that would hide a missing mount. All workers may share it. Use a
mount that can only be appended to (WORM, or an object store with a retention lock), which the
administrators of the database cannot change:

```sh
ACTION_FIREWALL_ANCHOR_DIR=/mnt/worm/action-firewall
```

**A webhook.** Every anchor is sent like the other webhooks, signed with
`ACTION_FIREWALL_WEBHOOK_SECRET` and repeated until it was accepted:

```sh
ACTION_FIREWALL_ANCHOR_WEBHOOK_URL=https://archive.internal/anchors
```

A message can arrive twice. Store every one of them, and give an alarm if two have the same `hour`
and a different `root`. The body is

```json
{"event_id":"evt_…","type":"audit.anchor","hour":"2026-12-22T10:00:00Z","chains":42,"events":317,"root":"9c1e…","previous_root":"47ab…","closed_at":"2026-12-22T11:10:03Z"}
```

Watch that the copy keeps growing: one anchor per hour, also when nothing happened.

After a restore the database does not have the last anchors of the directory. The gateway writes nothing more
into it then and logs an error, because the old lines are evidence. Give it a new, empty directory and keep the old one, see
[Backup and restore](backup-restore.md#after-a-restore).

## Verify

Once a day a worker checks what has changed since the last check, and all anchors. The result is in the
metrics and in the log. It reads each event in the first check after its hour was closed, and after that **about once a
month**. If somebody changes an event later and leaves its hash as it was, it can take that long until
it is found. A check by hand reads everything at once. So do it regularly, for example every week:

```sh
action-firewall audit verify                                   # all chains and all anchors
action-firewall audit verify -anchors /mnt/worm/action-firewall  # and compare with the copy
action-firewall audit verify -tenant shop -action act_4711     # only one chain, without anchors
```

It needs `ACTION_FIREWALL_MYSQL_DSN` and only reads.

| Exit code | Meaning |
| --- | --- |
| 0 | Everything that was checked fits |
| 1 | Something is missing, cut or changed. Each finding is a line with the tenant and the action, and with the hour of the anchor or the number of the event |
| 2 | It could not check. That is no proof of anything |

**Do the comparison with the copy from another machine** and with an account that can only read. Whoever
controls the gateway host also controls the program that says "ok".

## If something is wrong

1. Do not repair anything, and do not restore over it. Make a copy of the database first.
2. Narrow down the time. The events of an anchor were there when it was closed, 10 minutes after the end
   of its hour. So it happened **after** the hour of a finding, and if a chain has several, after the last of them. It
   happened before the first daily check that found it. A changed event (`edited_payload`) has no hour
   in the finding: see `occurred_at` of that event, and remember that the daily check reads it only once a
   month. Once it has found one, it stays there: check the rest by hand.
3. Ask who could write to the database at that time: accounts, backups, a restore, a manual correction.
   A restore from a backup without a new anchor directory looks exactly like manipulation.
4. Compare with the JSONL copy of the audit log, if you ship one, and with the records of the
   downstream service.

## What they cannot show

- Events that were removed **before their hour was closed**, so within the last 70 minutes. The
  JSONL copy or the binary log of MySQL has them.
- Events that were never written. The gateway writes them in the same transaction as the change,
  but somebody who changes an action directly in the database writes none.
- An event whose time is wrong by more than 48 hours, until its chain gets another one.
- Who did it.
