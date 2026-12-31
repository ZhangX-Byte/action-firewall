# Policy releases

## Drafts proposed from personal use

In [team handoff](workspaces.md#hand-off-one-action) the browser or CLI sends
only a fresh target mapping to `POST /api/v1/policies/impact` with `handoff:true`.
It includes `tool`, `policy_version`, `policy_seq` and a typed `change` without
local IDs or text. For policies the server returns the preview, scope and,
for authorized administrators, a single-use `preview_id`, complete candidate
and deterministic `handoff_id`. The existing `POST /api/v1/policies/releases`
uses both IDs, tool and the exact candidate YAML to save one inactive draft.
`409 handoff_exists` means check the original release with
`GET /api/v1/policies/releases/{tool}/{handoff_id}`. A stale preview requires
another comparison. The draft's author cannot approve it. Watch handoffs only
preview; no watch is published by either endpoint.

How to change the rules of a tool from the console, without a deployment, and how to go back.
This page is for the person who writes or approves rules. The decisions behind it are in
[ADR 0001, section 11](adr/0001-upgrade-to-v1.md#11-governance-v06).

- [In short](#in-short)
- [Who may do it](#who-may-do-it)
- [The life of a release](#the-life-of-a-release)
- [What a validation can and cannot prove](#what-a-validation-can-and-cannot-prove)
- [Shadow](#shadow)
- [What happens to waiting actions](#what-happens-to-waiting-actions)
- [Going back at night](#going-back-at-night)
- [Files and console](#files-and-console)
- [Rolling deployments](#rolling-deployments)
- [With the API](#with-the-api)
- [Before you approve](#before-you-approve)

## In short

From **Records**, select a request, choose **Set execution rule**, select
a field and enter a threshold. The gateway appends one rule to the loaded
policy. It does not copy a customer's data into the rule. Only a verified
numeric or boolean fact can be used to propose an allowance here. New
approval rules forbid self-approval. Shared tools use existing approval
routes; a single-workspace bundle can also name an eligible member.
String comparisons from records are limited to declared argument enums.
Free-text fields, string facts, personal identifiers and order numbers are
excluded. Amount comparisons require a matching three-letter currency
from the same source (arguments or facts). If that source declares
`currency`, ambiguous integers are currency-scoped by default. Check the
stored unit before choosing a threshold.

The visual editor merges changes into the loaded YAML. Before saving, expand
the full YAML diff to compare the active and proposed documents, including
comments, defaults, approval steps and notification targets. The server checks
the compiled rules marked `unchanged_rules` against the active version before
issuing a preview receipt. If an edit cannot be preserved, review the source
in the YAML editor instead. Mandatory file watches stay inherited, not copied
into a tenant release. If they cannot be separated without changing the
source, the editor shows the original YAML read-only. Correct the file
baseline and refresh before editing.

`POST /api/v1/policies/impact` accepts `tool`, `policy_version`, `policy_seq`
and either `action_id` with a typed `change` (see [Skill](skill.md#start-from-a-gateway-record))
or the administrator's candidate `yaml`. The server returns `scope`,
`tenant_id`, sample coverage, skipped cases and differences. The preview
only samples your workspace, even if the policy governs other workspaces.
Execution-rule previews use the latest 500 requests for that tool in the
last seven days. Interactive previews have a four-second budget. Read-only
previews, administrator previews and CLI receipt checks use independent
limits (one per workspace and two per server process in each group).
When rate limited, wait for `Retry-After` before trying again.
The subsequent formal release validation still covers the full policy scope.
Nothing is executed or delivered during either replay. Empty or partial
history cannot establish that a rule is safe.

For an authorized author, pass the exact returned `yaml`, `tool` and
`preview_id` to `POST /api/v1/policies/releases`. The ID is single-use,
bound to the author, tenant, tool, exact YAML and active policy, and valid
for up to ten minutes on the issuing process. The server retains at most
eight confirmations per identity, 32 per workspace and 1,024 per process.
A restart, eviction, replica change or conflict requires a new preview.
The older direct draft API remains available to authorized
administrators. Watch changes require `watch_admin`, `watch_version` and
`watch_seq`; they return a signed Watch replay for the separate publish
endpoint. They never grant permission to execute.

On an active release, checking the first live match searches this workspace's
retained `action.evaluated` events from the activation time forward. Audit
search accepts `oldest_since` (RFC 3339, inclusive) and confirms ascending
order with `order: "asc"`. The console stops at the first live match or after
ten pages; you can cancel or resume. Default audit search and exports remain
newest first.

A release is one policy text for one tool. It goes live in steps: you save a draft, the
gateway compares it with what happened lately, you watch it in shadow, **another person**
approves it, and somebody activates it. Every step is in the audit log.

Only the rules can be released, the content of `policy.yaml`. Arguments, limits, the SQL gate,
access, endpoints and secrets stay in deployed files.

If you never activate a release, nothing changes: every process uses its policy file, as
before v0.6.

## Who may do it

Approvers with `"policy_admin": true`:

```text
ACTION_FIREWALL_APPROVER_TOKENS={"<token>":{"approver_id":"nina","tenant_id":"shop","allowed_routes":["finance"],"policy_admin":true}, …}
```

It takes two of them, because nobody approves an own release. Neither a route nor
`can_manage` implies the right, and the identities of demo mode do not have it. Everybody else
sees on the page *Rules* which rules are in use and where they come from.

**A policy admin has power over the whole installation.** A policy is valid for every tenant
that uses the tool, so a release changes the rules for all of them. A policy admin also learns
something about the others:

- how many actions of all tenants together a release would treat differently, by decision;
- the names of tenants that a policy text mentions.

A report shows ids, rules and reason codes only for actions of the own tenant. But whoever
writes the rules also chooses the questions: a draft with a rule about one tenant and one amount
shows in its totals whether there was such an action. So give the right only to people who may
know about all tenants.

## The life of a release

| State | Meaning | Next |
| --- | --- | --- |
| Draft | The text compiles with the deployed definition, limits and inspection. It cannot be edited: a changed text is a new release | Validate |
| Validated | A report compares it with the rules in use | Start shadow, or let somebody approve it |
| In shadow | It is asked about every action, and its answers are only counted. One release per tool | Approve |
| Approved | Another person has read the report | Activate |
| In use | These rules decide | — |
| Replaced | They did once | Go back to it |
| Rejected | The end for a release that was never in use. Needs a reason | — |

- An approval needs a validation that is less than 24 hours old and that compared with the rules
  in use now. Otherwise validate again. In shadow the release stays there meanwhile. An approved
  release has to be approved again, because people approved another report.
- If the report found something that an approver has to know, each finding has to be accepted:

  | Finding | Meaning |
  | --- | --- |
  | `LOOSENED` | Actions that were replayed get a weaker answer |
  | `RULES_LOOSENED` | The texts alone show that the release may permit more, whatever the actions show |
  | `PARTIAL` | The time was up, more actions were skipped than replayed, or most of those with one former answer could not be replayed, such as all that were denied |
  | `NOTHING_REPLAYED` | Not one action could be replayed. The report proves nothing |

- Who skips the shadow has to give a reason.
- The author may activate the release after somebody else has approved it.

## What a validation can and cannot prove

A validation asks the rules in use and the new ones about stored actions of the tool. It chooses at
most 2,000 among the latest 20,000 of the last 7 days: the newest 500 of each decision, so that the few
that were refused are not lost among the many that were permitted, and then the newest of the rest. It
stops after 30 seconds. It uses what was stored with each action: arguments, facts, counters and the
sums of limits. Nothing is sent, and nobody is asked for anything.

It **can** show

- which of these actions would now be permitted, asked about, quarantined or denied, and which
  of that is weaker than today. That comes first in the report;
- how the rules themselves differ, in words. Constants are compared (`900 instead of 500`),
  other conditions are shown side by side.

It **cannot** show

- what did not happen lately. The report names the decisions that no action got, and how many of
  the recent actions it has looked at. Read the changes of the rules as well. Those that may permit
  more are marked, and that is a guess on the safe side: a changed condition is marked even if it
  permits less;
- what a higher limit would permit. A refused action has reserved nothing, so the sums before
  it are not stored, and it is skipped (`USAGE_MISSING`);
- anything about actions whose facts were redacted, too large or missing. They are counted by
  reason and never guessed;
- what people will do. An action that asks for approval may be approved or not;
- whether the facts would be the same today.

"Permits less" can be a mistake as well: it means more work for approvers, or customers who wait.

## Shadow

The release is asked about every submission and about every check before an execution, next to
the rules in use and with the same facts. It decides nothing, and nobody is notified.

An action counts once at its submission and once more at the check before it is executed. Repeated
submissions do not count. The numbers may miss a few actions when a process ends, so use them to
see whether something differs, not to add up amounts.

This is the shadow of one release. `serve --shadow-mode` is something else: it lets the whole
gateway decide without executing anything.

## What happens to waiting actions

An activation concerns actions that are not finished. The console says next to the button how many
of them your tenant has.

| State | What happens |
| --- | --- |
| `PENDING_APPROVAL` | Evaluated again within seconds or a few minutes, with fresh facts and the counters and sums of its submission. It is then permitted, rejected, quarantined, or asks for approval in a new round. **Approvals given so far no longer count.** The deadline stays the same |
| `APPROVED`, not sent yet | The new rules are asked before anything is sent |
| `QUARANTINED` | Stays. If a reviewer releases it, the new rules decide |
| `EXECUTING`, `UNKNOWN` | Not touched. It has been sent already |

- An approver who has the page open at that moment gets a message instead of an approval. The page
  shows the new answer by itself.
- The detail of an action shows both policy versions and the new answer.
- If a fact service does not answer, the action stays as it is and is tried again. People can still
  reject it.
- A text that means the same, for example with other comments, is no change. A change of only a
  notification channel is one.

No action is permitted or sent under rules that were replaced before: every process compares in the
database before it stores a decision. A process may take up to 5 seconds to notice an activation.
Until then it loads the new rules as soon as it has something to decide.

## Going back at night

Open the release that was in use before and press **Go back to this release**. It takes one policy
admin and a reason, no second person and no new validation.

- The rules change at once, for all processes.
- What was executed meanwhile stays executed. Look at it on the page *Records*.
- Waiting actions are evaluated again, as after every activation.
- It is refused with `validation_outdated` if definition, limits or inspection were changed by a
  deployment since that release was validated. Then start a new draft from its text, or go back to
  the policy file.

If the console cannot be reached, or there was no release before, an operator can go back to the
policy file. The command needs only the database:

```sh
action-firewall policy use-file refund_order -reason "refunds above 500 went through"
```

```text
refund_order uses its policy file again (activation 2); release rel_… is retired
```

Who did it is taken from the operating system or from `-by`, and nobody has checked it. The release
is then `Replaced`, so you can go back to it as well.

## Files and console

One of the two decides, never both.

| | The policy file decides | The console decides |
| --- | --- | --- |
| Since | the start, until the first activation | the first activation |
| A changed `policy.yaml` | takes effect with the next start | is ignored. The log and the page *Rules* say so |
| Changed definition, limits or `inspect` | take effect with the next start | the same, and the released rules are compiled against them |
| Back to the other | activate a release | `action-firewall policy use-file TOOL -reason TEXT` |

If the released rules do not fit the deployed files any more, for example because a limit is gone that
a rule reads, `serve` refuses to start and names the command above. A process that is running already and
learns of a release that it cannot use makes only that tool unavailable: submissions get
`503 policy_unavailable`, nothing is sent, and `/readyz` lists it under `unavailable_tools`. It never
falls back to other rules.

After a release was activated, put its text into the repository of your files too. Then a new
installation, or `use-file`, starts with the rules that you know.

## Rolling deployments

Processes with different files may run side by side for a while. Each answers submissions with its
own rules, as before. But only one version of the rules evaluates waiting actions again: the one that
was announced last, by a process that has just started or by an activation. Otherwise two processes would
send approval requests in turns.

- Start the new processes with the new files and stop the old ones. After that the new version is the
  current one, and waiting actions follow it.
- Until then an approval can be refused with `409 policy_changed`. Try again after the deployment.
- If you give up a deployment, stop the new processes. The old ones have logged
  `action-firewall leaves waiting actions of other policy versions alone` and take over by themselves
  when no process with the new version has given a sign of life for 2 minutes. A restart of one of
  them does the same at once.
- **Before the first activation every process has to run v0.6.** v0.5 knows nothing of releases and goes
  on using its file.

## With the API

Everything that the console does is a request below `/api/v1/policies/releases`. This publishes a policy
for `refund_order` from [`examples/actions`](../examples/actions) with `curl` and `jq`.
`$URL` is the gateway; `$NINA` and `$OMAR` are the tokens of two policy admins.

```sh
releases="$URL/api/v1/policies/releases"
as() { curl -sS -H "Authorization: Bearer $1" -H 'Content-Type: application/json' "${@:2}"; }

# Nina stores a draft and validates it.
sed 's/> 500 /> 900 /; s/<= 500/<= 900/' examples/actions/refund_order/policy.yaml > new-policy.yaml
draft=$(jq -n --rawfile yaml new-policy.yaml '{tool: "refund_order", yaml: $yaml}' | as "$NINA" "$releases" -d @-)
release="$releases/refund_order/$(jq -r .release.release_id <<< "$draft")"
as "$NINA" "$release/validate" -d "$(jq '{expected_revision: .release.revision}' <<< "$draft")" |
  jq '.release | {state, findings, replayed: .report.replayed, loosened: .report.loosened.pairs}'
```

```sh
# Omar reads the report. By sending its hash he accepts its findings.
seen=$(as "$OMAR" "$release")
jq '.release.report.rules[].text' <<< "$seen"
as "$OMAR" "$release/approve" -d "$(jq '.release | {expected_revision: .revision, acknowledged_report: .report_hash,
  reason: "Finance agreed to 900, ticket 4711. No shadow: only one number changes."}' <<< "$seen")" | jq '.release.state'
```

```sh
# Somebody activates it. replaces_seq is the activation that is in use now.
seq=$(as "$OMAR" "$URL/api/v1/policies/active" | jq '.policies[] | select(.tool == "refund_order") | .seq')
as "$OMAR" "$release/activate" -d "{\"replaces_seq\": $seq}" | jq '.activation'
```

```sh
# Who has changed the rules, and whether anybody has changed the record of it.
as "$OMAR" "$releases?tool=refund_order" | jq '.activations'
action-firewall audit verify -tenant '~installation' -action policy:refund_order
```

A request that is based on an old state changes nothing. Load the release again and look at it:

| Answer | Meaning |
| --- | --- |
| `409 release_conflict` | Somebody has changed the release since. `current_revision` and `current_state` say to what |
| `409 invalid_release_state` | The release is in a state in which this is not possible |
| `409 policy_changed` | Another activation came first. `current_seq` is the present one |
| `409 validation_outdated` | Older than 24 hours, or compared with other rules or another definition than those in use |
| `409 findings_not_acknowledged` | `acknowledged_report` is missing, or it is the hash of another report |
| `409 shadow_taken` | Another release of the tool is in shadow |
| `409 validation_running` | This process validates another release. Try again when it is done |
| `503 policy_busy` | A decision about the tool was open for too long. Nothing was changed. Try again after `Retry-After` seconds |
| `403 SAME_AUTHOR_FORBIDDEN` | The author cannot approve |
| `422 policy_invalid` | The text does not compile. `detail` says where |

## Before you approve

- [ ] You are not the one who has thought of the change.
- [ ] You have read every change of the rules, not only the numbers.
- [ ] You have opened some of the examples that would be permitted now.
- [ ] You know which decisions were not put to the test.
- [ ] The release was in shadow through a busy time, or it is clear why it can do without.
- [ ] You know which release or file you would go back to.
