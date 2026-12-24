import assert from 'node:assert/strict';
import { test } from 'node:test';
import { demoLaunch, recommendation } from '../src/demoLaunch';
import { advanceSnapshot, readDemoSnapshot } from '../src/demoSnapshot';
import { en } from '../src/i18n/en';
import { ja } from '../src/i18n/ja';
import { ko } from '../src/i18n/ko';
import { zh } from '../src/i18n/zh';
import type { DemoRun, IntentDetailResponse, Ledger } from '../src/types';

const final = {
  intent: { tenant_id: 'a', action_id: 'refund', state: 'SUCCEEDED', action_hash: 'h', policy_version: 'p' },
  approval_grants: [{ action_hash: 'h', policy_version: 'p', route_id: 'finance', approved_by: 'finance_reviewer' }],
} as IntentDetailResponse;
const ledger = (amount: number): Ledger => ({
  tenant_id: 'a', round: 1, orders: [{
    order_id: 'order_approve', paid_minor: 200000, refunded_minor: amount,
    remaining_refundable_minor: 200000 - amount, status: 'paid', version: 1,
  }],
});
const run = {
  scenario: 'pending_approval', before: ledger(0), after: ledger(0),
  steps: [{ response: { action_id: 'refund', status: 'PENDING_APPROVAL' } }],
} as DemoRun;

test('quick approval reads the final intent before the ledger, guide and audit advance together', async () => {
  let paid = 0;
  const snapshot = await readDemoSnapshot({
    async intent() { await Promise.resolve(); paid = 68000; return final; },
    async ledger() { return ledger(paid); },
    async audit() { assert.equal(paid, 68000); return { events: [] }; },
  }, 'refund', 'refund');
  assert.equal(snapshot.approvedId, 'refund');
  assert.ok(snapshot.detail);
  const updated = advanceSnapshot(run, snapshot.detail, snapshot.state);
  assert.equal(updated?.after?.orders?.[0].refunded_minor, 68000);
  assert.equal(updated?.after?.orders?.[0].remaining_refundable_minor, 132000);
  assert.equal(updated?.before?.orders?.[0].refunded_minor, 0);
  assert.equal(updated?.after, snapshot.state);
});

test('a reset, another tenant or an unrelated action cannot advance a previous snapshot', () => {
  assert.equal(advanceSnapshot(run, final, { ...ledger(68000), round: 2 }), run);
  assert.equal(advanceSnapshot(run, final, { ...ledger(68000), tenant_id: 'b' }), run);
  assert.equal(advanceSnapshot(run, { ...final, intent: { ...final.intent, action_id: 'other' } }, ledger(68000)), run);
});

test('the guide requires an approval on the current policy and in the current tenant', async () => {
  for (const intent of [{ tenant_id: 'b' }, { policy_version: 'old' }, { state: 'PENDING_APPROVAL' as const }]) {
    const snap = await readDemoSnapshot({
      async intent() { return { ...final, intent: { ...final.intent, ...intent } }; },
      async ledger() { return ledger(0); },
      async audit() { return {}; },
    }, 'refund', 'refund');
    assert.equal(snap.approvedId, undefined);
  }
});

test('site links select a known scenario only, without accepting identity or arbitrary input', () => {
  const launch = demoLaunch('#/playground?scenario=settlement_partial_allow&role=admin&amount=999&tenant_id=b');
  assert.deepEqual(launch, { workspace: 'tenant_commerce', id: 'settlement_partial_allow' });
  assert.equal(demoLaunch('#/playground?scenario=__proto__'), undefined);
  assert.equal(demoLaunch('#/inbox?scenario=pending_approval'), undefined);
  assert.equal(demoLaunch('#/playground?scenario=reset'), undefined);
  assert.equal(recommendation(en.playground, true, launch).id, 'ci_merge_pr_412');
  assert.equal(recommendation(en.playground, true, launch).target, 'pr_412');
  assert.equal(recommendation(en.playground, false, launch).target, 'payee_ok');
  assert.equal(recommendation(en.playground, false, demoLaunch('#/playground?scenario=settlement_overdraw_deny')).target, 'payee_over');
});

test('recommendations have a localized title and explanation in all four languages', () => {
  for (const id of ['sql_staging_allow', 'sql_bypass_subquery_deny', 'sql_bypass_cte_deny',
    'sql_bypass_for_update_deny', 'sql_prod_approve', 'ci_merge_pr_412', 'allow_refund',
    'pending_approval', 'prompt_injection_deny', 'frequency_quarantine', 'settlement_partial_allow', 'settlement_overdraw_deny']) {
    const launch = demoLaunch('#/playground?scenario=' + id);
    assert.ok(launch);
    for (const language of [en, zh, ja, ko]) {
      const suggestion = recommendation(language.playground, launch.workspace === 'tenant_engineering', launch);
      assert.equal(suggestion.id, id);
      assert.ok(suggestion.title && suggestion.body && suggestion.cta);
    }
  }
});
