# Scenario blueprints

These six files are generic starting policies for actions where an AI-assisted
workflow can reach money, ledger state, shared databases, CI merges, or
production data. They are examples, not production-ready policy decisions. Bind
the trusted identity, target, and Fact Provider response to your own systems
before using one.

All monetary values use integer minor units. A field ending in `_minor` is
interpreted by the surrounding system as cents, pence, or another smallest
currency unit. The policy engine does not perform currency conversion.

## Blueprint guide

| Blueprint | Main risk boundary | Fact Provider fields |
| --- | --- | --- |
| [Cross-system settlement](cross-system-settlement.yaml) | Parallel migration balances and bank receipt writeback | `payee`, `in_monthly_payee_list`, `authoritative_settlement_mode`, `authoritative_amount_minor`, `legacy_available_minor`, `new_available_minor`, `receipt_paid_minor`, `approved_payout_minor`, `receipt_exists`, `receipt_used`, `receipt_status`, `receipt_payee_id`, `receipt_settlement_item_id`, `receipt_no`, `unsettled_duplicate_split`, `returned_transfer`, `account_frozen` |
| [Customer refund](customer-refund.yaml) | Non-standard dispute refunds | `owner_id`, `refunded_amount_minor`, `paid_amount_minor` |
| [Reconciliation writeback](reconciliation-writeback.yaml) | Exact matching with isolated accounting exceptions | `accounting_period_closed`, `already_reconciled`, `current_version`, `amount_difference_minor`, `cross_period_adjustment`, `has_chargeback_or_refund`, `tax_sensitive` |
| [Operations data fix](ops-data-fix.yaml) | High-risk internal data corrections | `valid_work_order`, `max_affected_rows`, `environment_write_allowed` |
| [Team SQL write gate](team-sql-write.yaml) | Shared staging/prod SQL writes with conservative lexer guards and no self-approval | `environment`, `database_write_allowed`, `row_estimate_available`, `estimated_rows` |
| [CI/CD merge gate](ci-merge-gate.yaml) | Automated/agent PR merges with check, path, AI diff-size, and velocity guards | `ci_passed`, `security_scan_passed`, `touches_sensitive_path`, `ai_authored`, `changed_lines`, `recent_merges_1h` |

The settlement blueprint distinguishes account availability from the amount
being cleared in this action. `legacy_available_minor` and
`new_available_minor` are the current balances that may have funds left after
the writeback. `legacy_clear_minor` and `new_clear_minor` are action arguments
for this settlement only. The blueprint requires their sum to equal
`receipt_paid_minor`, while each clear amount stays within its corresponding
available balance. This supports periodic or partial settlement with balances
remaining in either system. `bank_receipt_no` and `settlement_item_id` are
passed as formal business arguments (not only in `evidence_refs`) so they
participate directly in the canonical `ActionHash` and approval binding.

The policies also use action arguments such as `amount_minor`,
`calculated_amount_minor`, `settlement_mode`, `settlement_item_id`,
`bank_receipt_no`, `provided_version`, `affected_rows`, `environment`, `sql`,
`base_branch`, `head_sha`, and `operation`. Define those fields in the matching
`ActionDefinition` with your own limits and idempotency key arguments. The
`actor_tool_10m` counter is the predefined sliding-window counter exposed by
the MVP engine.

For [`team-sql-write.yaml`](team-sql-write.yaml), impacted row counts MUST NOT
come from untrusted model arguments. Instead, the server-side Fact Provider
binds a read-only `EXPLAIN` / row estimate to the target database and SQL
digest and returns authoritative `row_estimate_available` and `estimated_rows`
facts (fail-closed: unavailable or `> 50` forces non-self `tech_lead`
approval). As defense-in-depth, downstream SQL executors should also enforce a
hard `RowsAffected` cap inside the database transaction and roll back on
overflow.

## Loading a blueprint

The CLI requires an action definition that matches the policy tool and target
schema. The repository's refund demo definition is intentionally not reused by
these blueprints.

```sh
go run ./cmd/action-firewall eval \
  -definition path/to/action-definition.yaml \
  -policy blueprints/customer-refund.yaml \
  -input path/to/cases.jsonl

go run ./cmd/action-firewall replay \
  -definition path/to/action-definition.yaml \
  -policy blueprints/customer-refund.yaml \
  -compare path/to/candidate-policy.yaml \
  -input path/to/cases.jsonl
```

The Fact Provider request should use the generic `target.type`, `target.id`,
and `requested_facts` contract. Its response must be bound to the same tenant
and target before the policy is evaluated. Keep actor, subject, and agent
identity fields in the trusted transport context rather than accepting them
from model-supplied arguments.
