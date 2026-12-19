# Scenario blueprints

These four files are generic starting policies for actions where an AI-assisted
workflow can reach money, ledger state, or production data. They are examples,
not production-ready policy decisions. Bind the trusted identity, target, and
Fact Provider response to your own systems before using one.

All monetary values use integer minor units. A field ending in `_minor` is
interpreted by the surrounding system as cents, pence, or another smallest
currency unit. The policy engine does not perform currency conversion.

## Blueprint guide

| Blueprint | Main risk boundary | Fact Provider fields |
| --- | --- | --- |
| [Cross-system settlement](cross-system-settlement.yaml) | Parallel migration balances and bank receipt writeback | `payee`, `in_monthly_payee_list`, `authoritative_settlement_mode`, `authoritative_amount_minor`, `new_balance_minor`, `legacy_balance_minor`, `bank_receipt_amount_minor`, `receipt_reconciled`, `settled_amount_minor`, `payable_amount_minor`, `approved_amount_minor` |
| [Customer refund](customer-refund.yaml) | Non-standard dispute refunds | `owner_id`, `refunded_amount_minor`, `paid_amount_minor` |
| [Reconciliation writeback](reconciliation-writeback.yaml) | Exact matching with isolated accounting exceptions | `accounting_period_closed`, `already_reconciled`, `current_version`, `amount_difference_minor`, `cross_period_adjustment`, `has_chargeback_or_refund`, `tax_sensitive` |
| [Operations data fix](ops-data-fix.yaml) | High-risk internal data corrections | `valid_work_order`, `max_affected_rows`, `environment_write_allowed` |

The policies also use action arguments such as `amount_minor`,
`calculated_amount_minor`, `settlement_mode`, `bank_receipt_no`,
`provided_version`, `affected_rows`, `environment`, and `operation`. Define
those fields in the matching `ActionDefinition` with your own limits and
idempotency key arguments. The `actor_tool_10m` counter is the predefined
sliding-window counter exposed by the MVP engine.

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
