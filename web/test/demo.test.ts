import assert from 'node:assert/strict';
import { test } from 'node:test';
import { demoLaunch, sampleLabels, scenarios } from '../src/demoLaunch';
import { initialQueue, policyRecord } from '../src/queue';
import { en } from '../src/i18n/en';
import { ja } from '../src/i18n/ja';
import { ko } from '../src/i18n/ko';
import { zh } from '../src/i18n/zh';
import type { AuditEvent, IntentSummary } from '../src/types';

test('first visit favors my approvals, then open reviews, then history', () => {
  const counts = { actionable_by_me: 0, waiting_others: 0, quarantined: 0, unknown: 0, all: 0 };
  assert.equal(initialQueue(counts), 'actionable_by_me');
  assert.equal(initialQueue({ ...counts, all: 5 }), 'all');
  assert.equal(initialQueue({ ...counts, all: 5, waiting_others: 2 }), 'waiting_others');
  assert.equal(initialQueue({ ...counts, all: 5, waiting_others: 2, actionable_by_me: 1 }), 'actionable_by_me');
});

const hit = { rule_id: 'check', reason_code: 'REVIEW', decision: 'approve' };
const completed = {
  tenant_id: 'a', action_id: 'request', policy_version: 'p', state: 'SUCCEEDED',
  result: { policy_version: 'p', hits: [hit], reason_code: 'REVIEW' },
} as IntentSummary;
const recorded = {
  tenant_id: 'a', action_id: 'request', policy_version: 'p', reason_code: 'REVIEW', details: { hits: [hit] },
} as AuditEvent;

test('executor fields and events from other tenants, requests or policy versions are not decisions', () => {
  for (const changed of [{ tenant_id: 'b' }, { policy_version: 'old' }, { action_id: 'other' }]) {
    assert.deepEqual(policyRecord(completed, [{ ...recorded, ...changed }]).matched, []);
  }
  assert.deepEqual(policyRecord(completed).matched, []);
});

test('only label a decisive rule when the recorded reason matches a hit', () => {
  const pending = { ...completed, state: 'PENDING_APPROVAL' as const };
  assert.equal(policyRecord(pending).primary, 'REVIEW');
  assert.equal(policyRecord(completed, [recorded]).primary, 'REVIEW');
  const rechecked = policyRecord(completed, [recorded, { ...recorded, reason_code: 'ALREADY_APPROVED' }]);
  assert.equal(rechecked.primary, undefined);
  assert.deepEqual(rechecked.matched, [hit]);
});

test('site links select a known scenario only, without accepting identity or arbitrary input', () => {
  const launch = demoLaunch('#/playground?scenario=settlement_partial_allow&role=admin&amount=999&tenant_id=b');
  assert.deepEqual(launch, { workspace: 'tenant_commerce', id: 'settlement_partial_allow' });
  assert.equal(demoLaunch('#/playground?scenario=__proto__'), undefined);
  assert.deepEqual(demoLaunch('#/inbox?scenario=pending_approval&role=platform_admin'), {id:'pending_approval',workspace:'tenant_commerce'});
  assert.equal(demoLaunch('#/inbox?scenario=reset'), undefined);
  assert.equal(demoLaunch('#/audit?scenario=pending_approval'), undefined);
});

test('all request templates have localized labels and a single source workspace', () => {
  for (const language of [en,zh,ja,ko]) {
    const labels = sampleLabels(language.samples.scenarios);
    assert.deepEqual(Object.keys(labels).sort(),Object.keys(scenarios).sort());
    for (const [id, title] of Object.entries(labels)) {
      const launch=demoLaunch('#/inbox?scenario='+id);
      assert.ok(title && launch);
      assert.equal(launch.workspace,scenarios[launch.id].workspace);
      assert.ok(scenarios[launch.id].target);
    }
  }
});
