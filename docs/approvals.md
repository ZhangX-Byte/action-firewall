# Approvals while people are away

What an approver can do when the right person is on holiday, when an action waits too long, or when
somebody else knows better. The decisions behind it are in
[ADR 0001, section 11](adr/0001-upgrade-to-v1.md#approval-operations).

- [In short](#in-short)
- [Hand over one approval](#hand-over-one-approval)
- [Let somebody stand in for you](#let-somebody-stand-in-for-you)
- [Reminders](#reminders)
- [Who counts as one person](#who-counts-as-one-person)
- [In the audit log](#in-the-audit-log)

## In short

| You want | Use | Lasts |
| --- | --- | --- |
| Somebody else to decide **this one action** | *Hand over to somebody else*, under *Approvals* in the console | until the action is decided or evaluated again |
| Somebody else to decide **all of a route** while you are away | *Delegations* | until the day you choose, at most 14 days |
| A message when an action waits too long | `approval.escalate_after` in the bundle | |

None of them gives anybody a right that the requester of an action must not have: nobody can approve the
own action this way, and with `distinct_approvers` one person still cannot decide twice.

Every process has to run v0.6 or later before anybody uses these, see the
[release notes](releases/v0.6.0.md).

## Hand over one approval

An approver of a route names another approver of the same route, with a reason. From then on **only that
person** can approve this route of this action. It is meant for "Omar knows this customer".

- It does not give more time. The deadline stays as it is.
- Only a policy admin can change it afterwards. So think before you hand something over to
  somebody who has just gone home.
- If the person named has a stand-in, the stand-in can decide as well.
- Every approver of the route can still **reject** the action, because that is always safe.
- If the rules change and the action is evaluated again, it needs new approvals and is open to
  everybody again.
- What is approved already cannot be handed over.

## Let somebody stand in for you

A delegation lets one person decide one of your routes for you. You choose the route, the person, the
end and a reason.

- It starts at once and ends at the time you have chosen, at most 14 days later. For a longer holiday create another one.
- **Only what is your own.** Somebody who stands in for you cannot pass that on.
- You, the other person or a policy admin can end it at any time. It cannot be used from that moment on,
  and it cannot be started again. What was approved before stays approved.
- The approval names both people: who has clicked, and for whom.
- Both count. If you have requested the action, the other person cannot approve it for you. If one of
  you has approved another route already and the tool wants different people, the approval is refused.
- With [OIDC](operations/sign-in.md) the gateway knows your roles only while you sign in. If you lose a role, what you
  have lent lasts until its end. A policy admin should end it when somebody leaves.

## Reminders

In the `bundle.yaml` of a tool:

```yaml
approval:
  ttl: 4h
  escalate_after: 1h
  escalate_notify: [finance-leads]
```

If an action has waited for one hour, one message goes to each of these channels of `ACTION_FIREWALL_NOTIFY_CHANNELS`,
and the console shows it as overdue.

- **One message per round.** An action that is evaluated again and asks for new approvals starts a new
  round and can remind once more. An approval of one of several routes does not start the time anew, nor does handing it over.
- A message changes nothing about who may decide, and it does not extend the deadline.
- A message can arrive twice if the channel did not confirm the first one.
- Without the two keys nothing is sent.

## Who counts as one person

Two rules, and they differ on purpose:

- **To refuse something**, the gateway is generous: `Nina`, `nina ` and the same name with other Unicode forms
  are one person. She cannot approve what one of them has requested.
- **To permit something**, it is exact: a delegation for `nina` is not one for `Nina`. If an id is
  written in two ways, neither gets the rights of the other.

Letters of different alphabets that only look the same are different people. Your identity
provider has to prevent such names.

## In the audit log

Handing over and reminding are events of the action, and the console shows them in its history. Every
delegation has a chain of its own, `delegation:<id>`, which *Audit trail* on the page *Delegations* opens. On the command line:

```sh
action-firewall audit verify -tenant shop -action delegation:<id>
```
