import type { Messages } from './i18n';

// Links from the static site can select a recommendation, never credentials,
// arbitrary inputs or an action to submit.
export const scenarios = {
  sql_staging_allow: { tool: 'execute_sql', target: 'staging_orders_db' },
  sql_bypass_subquery_deny: { tool: 'execute_sql', target: 'staging_orders_db' },
  sql_bypass_cte_deny: { tool: 'execute_sql', target: 'staging_orders_db' },
  sql_bypass_for_update_deny: { tool: 'execute_sql', target: 'prod_orders_db' },
  sql_prod_approve: { tool: 'execute_sql', target: 'prod_orders_db' },
  ci_merge_pr_412: { tool: 'merge_pull_request', target: 'pr_412' },
  dual_approval: { tool: 'refund_order', target: 'order_dual' },
  if_match_conflict: { tool: 'refund_order', target: 'order_conflict' },
  downstream_timeout_unknown: { tool: 'refund_order', target: 'order_timeout' },
  pending_approval: { tool: 'refund_order', target: 'order_approve' },
  allow_refund: { tool: 'refund_order', target: 'order_ok' },
  prompt_injection_deny: { tool: 'refund_order', target: 'order_other' },
  frequency_quarantine: { tool: 'refund_order', target: 'order_freq_6' },
  settlement_partial_allow: { tool: 'settle_payee_balance', target: 'payee_ok' },
  settlement_overdraw_deny: { tool: 'settle_payee_balance', target: 'payee_over' },
} as const;

export function demoLaunch(hash: string) {
  const [route, query] = hash.split('?');
  if (route !== '#/playground' && route !== '#/inbox') return;
  const value = new URLSearchParams(query).get('scenario');
  if (!value || !Object.hasOwn(scenarios, value)) return;
  const id = value as keyof typeof scenarios;
  return { id, tool: scenarios[id].tool };
}

export type Sample = keyof typeof scenarios;

export function sampleLabels(s: Messages['samples']['scenarios']): Record<Sample, string> {
  return {
    ci_merge_pr_412: s.ci_merge_pr_412_title, sql_prod_approve: s.sql_prod_approve_title,
    sql_staging_allow: s.sql_staging_allow_title, sql_bypass_subquery_deny: s.sql_bypass_subquery_deny_title,
    sql_bypass_cte_deny: s.sql_bypass_cte_variant, sql_bypass_for_update_deny: s.sql_bypass_for_update_variant,
    allow_refund: s.allow_refund_title, prompt_injection_deny: s.prompt_injection_deny_title,
    pending_approval: s.pending_approval_title, dual_approval: s.dual_approval_title,
    downstream_timeout_unknown: s.downstream_timeout_unknown_title, if_match_conflict: s.if_match_conflict_title,
    frequency_quarantine: s.frequency_quarantine_title, settlement_partial_allow: s.settlement_partial_allow_title,
    settlement_overdraw_deny: s.settlement_overdraw_variant,
  };
}
