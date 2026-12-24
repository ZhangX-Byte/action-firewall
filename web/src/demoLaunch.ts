import type { Messages } from './i18n';

// Links from the static site can select a recommendation, never credentials,
// arbitrary inputs or an action to submit.
const scenarios = {
  sql_staging_allow: { workspace: 'tenant_engineering', target: 'staging_orders_db' },
  sql_bypass_subquery_deny: { workspace: 'tenant_engineering', target: 'staging_orders_db' },
  sql_bypass_cte_deny: { workspace: 'tenant_engineering', target: 'staging_orders_db' },
  sql_bypass_for_update_deny: { workspace: 'tenant_engineering', target: 'prod_orders_db' },
  sql_prod_approve: { workspace: 'tenant_engineering', target: 'prod_orders_db' },
  ci_merge_pr_412: { workspace: 'tenant_engineering', target: 'pr_412' },
  pending_approval: { workspace: 'tenant_commerce', target: 'order_approve' },
  allow_refund: { workspace: 'tenant_commerce', target: 'order_ok' },
  prompt_injection_deny: { workspace: 'tenant_commerce', target: 'order_other' },
  frequency_quarantine: { workspace: 'tenant_commerce', target: 'order_freq_6' },
  settlement_partial_allow: { workspace: 'tenant_commerce', target: 'payee_ok' },
  settlement_overdraw_deny: { workspace: 'tenant_commerce', target: 'payee_over' },
} as const;

export function demoLaunch(hash: string) {
  const [route, query] = hash.split('?');
  if (route !== '#/playground') return;
  const value = new URLSearchParams(query).get('scenario');
  if (!value || !Object.hasOwn(scenarios, value)) return;
  const id = value as keyof typeof scenarios;
  return { id, workspace: scenarios[id].workspace };
}

export function recommendation(P: Messages['playground'], engineering: boolean, launch?: ReturnType<typeof demoLaunch>) {
  const workspace = engineering ? 'tenant_engineering' : 'tenant_commerce';
  const id = launch?.workspace === workspace ? launch.id : engineering ? 'ci_merge_pr_412' : 'pending_approval';
  const S = P.scenarios;
  const suggestions = {
    ci_merge_pr_412: [P.suggestedEngTitle, P.suggestedEngBody],
    pending_approval: [P.suggestedComTitle, P.suggestedComBody],
    sql_staging_allow: [S.sql_staging_allow_title, S.sql_staging_allow_text],
    sql_bypass_subquery_deny: [S.sql_bypass_subquery_deny_title, S.sql_bypass_subquery_deny_text],
    sql_bypass_cte_deny: [S.sql_bypass_cte_variant, P.cteHint],
    sql_bypass_for_update_deny: [S.sql_bypass_for_update_variant, P.lockHint],
    sql_prod_approve: [S.sql_prod_approve_title, P.prodHint],
    allow_refund: [S.allow_refund_title, S.allow_refund_text],
    prompt_injection_deny: [S.prompt_injection_deny_title, S.prompt_injection_deny_text],
    frequency_quarantine: [S.frequency_quarantine_title, P.frequencyHint],
    settlement_partial_allow: [S.settlement_partial_allow_title, P.settlementHint],
    settlement_overdraw_deny: [S.settlement_overdraw_variant, P.overdrawHint],
  };
  const [title, body] = suggestions[id];
  return { id, title, body, target: scenarios[id].target, cta: engineering ? P.suggestedEngCta : P.suggestedComCta };
}
