import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  credentialLiveUntil, currentGrants, GIVE_UP_AFTER, isRunning, nextRefresh, reconciliation, resolutionOf,
} from '../src/execution';
import type { Attempt, GrantView, IntentDetailResponse, IntentSummary } from '../src/types';

const now = Date.parse('2026-12-22T12:00:00Z');
const at = (ms: number) => new Date(now + ms).toISOString();

const intent = (over: Partial<IntentSummary> = {}): IntentSummary => ({
  tenant_id: 't', action_id: 'act_1', actor_id: 'alice', tool_name: 'refund', idempotency_key: 'k', action_hash: 'h1',
  policy_version: 'p1', state: 'APPROVED', required_routes: [], expires_at: at(300_000), version: 1, created_at: at(0),
  updated_at: at(0), ...over,
});
const grant = (over: Partial<GrantView> = {}): GrantView => ({
  route_id: 'finance', action_hash: 'h1', policy_version: 'p1', approved_by: 'bob', approved_at: at(0), expires_at: at(0), ...over,
});
const attempt = (over: Partial<Attempt> = {}): Attempt => ({ attempt_id: 'att_1', ...over });
const detail = (i: Partial<IntentSummary>, over: Partial<IntentDetailResponse> = {}): IntentDetailResponse => ({
  intent: intent(i), approval_grants: [], ...over,
});

test('only permitted, rechecking and executing actions are running', () => {
  for (const s of ['APPROVED', 'RECHECKING', 'EXECUTING']) assert.equal(isRunning(s), true, s);
  for (const s of ['PENDING_APPROVAL', 'QUARANTINED', 'UNKNOWN', 'SUCCEEDED', 'FAILED', 'REJECTED', 'EXPIRED', undefined]) {
    assert.equal(isRunning(s), false, s);
  }
});

test('a running action is refreshed quickly first and then less often', () => {
  assert.equal(nextRefresh(intent(), now, 0), 1000);
  assert.equal(nextRefresh(intent({ state: 'EXECUTING' }), now, 30_000), 3000);
  assert.equal(nextRefresh(intent({ state: 'RECHECKING' }), now, 120_000), 10_000);
});

test('refreshing stops when the action settles or nothing changes any more', () => {
  for (const state of ['PENDING_APPROVAL', 'QUARANTINED', 'SUCCEEDED', 'FAILED', 'REJECTED', 'EXPIRED'] as const) {
    assert.equal(nextRefresh(intent({ state }), now, 0), undefined, state);
  }
  assert.equal(nextRefresh(intent(), now, GIVE_UP_AFTER - 1), 10_000);
  assert.equal(nextRefresh(intent(), now, GIVE_UP_AFTER), undefined);
  // The limit must outlast the execution window and the longest pause between two queries.
  assert.ok(GIVE_UP_AFTER > 10 * 60_000);
});

test('UNKNOWN is refreshed only while the system still asks the downstream', () => {
  const unknown = (next_run_at?: string) => intent({ state: 'UNKNOWN', next_run_at });
  assert.equal(nextRefresh(unknown(), now, 0), undefined);
  assert.equal(nextRefresh(unknown(at(20_000)), now, 0), 22_000);
  assert.equal(nextRefresh(unknown(at(600_000)), now, 0), 60_000);
  assert.equal(nextRefresh(unknown(at(-600_000)), now, 0), 5000);
  assert.equal(nextRefresh(unknown(at(600_000)), now, GIVE_UP_AFTER), undefined);
});

test('grants of an earlier round, hash or policy version do not count', () => {
  const all = [grant(), grant({ round: 2, route_id: 'security' }), grant({ round: 2, action_hash: 'old' }), grant({ round: 2, policy_version: 'old' })];
  assert.deepEqual(currentGrants(detail({ approval_round: 2 }, { approval_grants: all })).map(g => g.route_id), ['security']);
  // An older server sends no rounds at all: everything is round 1.
  assert.equal(currentGrants(detail({}, { approval_grants: [grant()] })).length, 1);
  assert.deepEqual(currentGrants(undefined), []);
});

test('the credential of the last attempt decides when NOT_APPLIED is possible', () => {
  assert.equal(credentialLiveUntil(detail({ state: 'UNKNOWN' })), undefined);
  const d = detail({ state: 'UNKNOWN' }, {
    attempts: [attempt({ credential_expires_at: at(60_000) }), attempt({ credential_expires_at: at(10_000) }), attempt()],
  });
  // 30 seconds are added for a downstream clock that is behind.
  assert.equal(credentialLiveUntil(d), now + 90_000);
});

test('reconciliation tells waiting, exhausted and impossible apart', () => {
  const unknown = (i: Partial<IntentSummary>, attempts: Attempt[]) => detail({ state: 'UNKNOWN', approval_round: 1, ...i }, { attempts });
  assert.equal(reconciliation(detail({ state: 'EXECUTING' })), undefined);
  // An older server says nothing about reconciliation, so neither does the console.
  assert.equal(reconciliation(detail({ state: 'UNKNOWN' })), undefined);
  assert.deepEqual(reconciliation(unknown({ next_run_at: at(5000), reconcile_count: 1 }, [attempt({ query_count: 1, last_query_result: 'IN_PROGRESS' })])),
    { phase: 'waiting', queries: 1, lastResult: 'IN_PROGRESS', nextAt: at(5000) });
  assert.equal(reconciliation(unknown({ reconcile_count: 10 }, [attempt({ query_count: 10 })]))?.phase, 'exhausted');
  // The system gave up without asking, because the downstream has no query.
  assert.equal(reconciliation(unknown({ reconcile_count: 1 }, [attempt({ query_count: 0 })]))?.phase, 'manual');
  assert.equal(reconciliation(unknown({}, []))?.phase, 'manual');
});

test('who resolved an UNKNOWN action', () => {
  assert.equal(resolutionOf(intent({ state: 'SUCCEEDED' })), undefined);
  assert.equal(resolutionOf(intent({ state: 'SUCCEEDED', manual_resolve_evidence_ref: 'query:att_1' })), 'automatic');
  assert.equal(resolutionOf(intent({ state: 'FAILED', manual_resolve_evidence_ref: 'bank_1', manual_resolved_by: 'bob' })), 'manual');
});

test('approvals and releases name what the page has shown', async () => {
  const sent: unknown[] = [];
  globalThis.fetch = async (path, init) => {
    sent.push([path, JSON.parse(String(init?.body))]);
    return new Response('{}');
  };
  const { api } = await import('../src/api');
  await api.approve('t', intent({ approval_round: 2 }), { route_id: 'finance' });
  await api.releaseQuarantine('t', intent({ version: 0 }), { mode: 'recheck', reason: 'ok' });
  assert.deepEqual(sent, [
    ['/api/v1/intents/act_1/approve', { route_id: 'finance', expected_round: 2 }],
    ['/api/v1/intents/act_1/release-quarantine', { mode: 'recheck', reason: 'ok', expected_version: 0 }],
  ]);
});
