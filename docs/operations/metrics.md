# Metrics

What the gateway tells Prometheus, and what is worth an alarm. The rules are in
[`alerts.yml`](alerts.yml), and the [runbook](runbook.md) says what to do about each.

## Turn them on

```sh
ACTION_FIREWALL_METRICS_ADDR=127.0.0.1:9464 action-firewall serve
```

They have a listener of their own, with the path `/metrics`, and are off without the variable. There is **no sign-in**: bind them to an
address that only your Prometheus reaches. They name tools, states and counts, but never a tenant,
a person or an action.

```yaml
scrape_configs:
  - job_name: action-firewall   # the rules expect this name
    static_configs:
      - targets: ["gateway-1:9464", "gateway-2:9464"]
rule_files: [alerts.yml]
```

Scrape **every** process, API and workers. Counters are those of one process and start at zero with it,
so add them up over all. Gauges about actions and messages come from the database: every process tells
the same number, so take the maximum and never the sum.

## What there is

All names begin with `action_firewall_`. Counters of this process:

| Name | Labels | Counts |
| --- | --- | --- |
| `submissions_total` | `tool`, `decision` | Submissions by decision, or `replayed` |
| `reviews_total` | `tool`, `review` | What people decided: `approved`, `rejected`, `reassigned`, `quarantine_reviewed`, `unknown_resolved` |
| `reevaluations_total` | `tool`, `decision` | Waiting actions that were evaluated again under changed rules |
| `executions_total` | `tool`, `outcome` | Requests to your services: `succeeded`, `failed`, `unknown`, and `not_sent` |
| `execution_duration_seconds` | `tool` | A histogram: how long your services took |
| `reconciliations_total` | `tool`, `result` | Steps after an unknown result. `exhausted` means that a person has to look |
| `leases_expired_total` | `tool`, `work` | Work that a worker did not finish in time |
| `actions_expired_total` | `tool` | Actions that nobody approved or executed in time |
| `escalations_total` | `tool` | Reminders about waiting approvals |
| `deliveries_total` | `kind`, `result` | Tries to deliver a message: `sent`, `dropped`, `retry`, `dead` |
| `transactions_repeated_total` | | Transactions that ran again after a deadlock or a lost race |
| `shadow_evaluations_total` | `tool`, `result` | Answers of a release in shadow, `same` or `different` |
| `job_failures_total` | `task` | Failed rounds of `anchors`, `verification` and `retention` |
| `watch_eval_errors_total` | `tool`, `reason` | Non-blocking Watch evaluation errors during initial submissions (`evaluation_error`, `rule_cost_exceeded`, `total_cost_exceeded`, `timeout`, `panic`, `invalid_arguments`) |

Gauges, read from the database:

| Name | Labels | Shows |
| --- | --- | --- |
| `actions` | `state` | Actions that are not finished. 10000 means that many or more |
| `oldest_action_age_seconds` | `state` | How long the oldest of them has been waiting. Where 10000 or more wait, only that many were looked at |
| `outbox_messages` | `status` | Messages that are `open` or `dead` |
| `outbox_oldest_open_age_seconds` | | Age of the oldest message that still has to be delivered |
| `watch_materialize_open` | | Watch materialization seeds waiting to be materialized into `action_alerts`. 10000 means that many or more |
| `audit_anchored_until_timestamp_seconds` | | End of the last hour with an [anchor](audit-anchors.md) |
| `audit_verified_timestamp_seconds`, `audit_breaks`, `audit_verification_complete` | | When the audit log was verified last, what was found, and whether everything could be checked |
| `policy_active_seq`, `policy_loaded_seq` | `tool` | The last activation of rules, and the one that this process uses. They should be equal |
| `policy_unavailable` | `tool` | 1 if this process refuses the actions of the tool because it cannot use its rules |
| `policy_files_apart` | `tool` | 1 if this process has no worker and has had other rules for the tool than the workers for a minute. Different files are the usual reason |
| `policy_release_active` | `tool` | 1 if the rules come from the console, 0 for the file |
| `metrics_source_up` | `source` | 0 if `actions`, `outbox`, `audit` or `policies` could not be read |

## Reading them

- **Labels** have a fixed set of values or a limited number of them. What does not fit counts as `other`.
- **A gauge that is missing** could not be read in time. It is left out instead of showing an old value,
  and `action_firewall_metrics_source_up{source="..."}` is 0. Alarm on that, too: otherwise a lost database
  looks like a quiet day.
- **The age of the oldest waiting action** says more than how many wait. If it grows for permitted actions, no worker runs.
- **Unknown results** are the number to look at every day. Each may be an effect that nobody knows of.
