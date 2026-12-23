# Retention

What the gateway deletes by itself, what it never deletes, and what you have to do.

| Data | Kept for |
| --- | --- |
| Delivered webhooks and channel messages | `ACTION_FIREWALL_OUTBOX_RETENTION`, by default 30 days (`720h`), at least `24h` |
| Messages that could not be delivered, and those still to be sent | for ever. They are not lost silently |
| Sums of [limits](../action-bundles.md#limits) | 40 days after the end of their hour or day, and longer while an action that waits or is `UNKNOWN` has reserved an amount in it |
| Actions, idempotency slots, approvals, delegations, attempts, audit events, anchors | for ever |

The workers delete in small batches, so other requests do not wait for them. Nothing needs to be scheduled.

**The gateway never deletes actions, slots or audit events, and neither should you.** A slot is what keeps an
action from being executed a second time. Without its events a chain is broken, and an [anchor](audit-anchors.md)
shows that.

If a law asks you to delete personal data, keep it out of the gateway in the first place: use ids in
the arguments and not names or free text. What a person has written as a reason, and the arguments, are in the
database and in its backups.

How much space that takes, and how to measure it: [Capacity](capacity.md#disk-space).
