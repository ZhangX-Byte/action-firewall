import assert from 'node:assert/strict';
import { test } from 'node:test';
import { recordFields, storedUnits } from '../src/recordRule';
import { findLiveHit, firstLiveHit, type MatchProgress } from '../src/releases';
import type { ActionInfo, AuditEvent, IntentSummary, PolicyRelease } from '../src/types';

test('live hit scans forward, stops at the first real hit, bounds work and resumes safely', async () => {
  const release = { tool: 'credit', policy_version: 'v2', state: 'ACTIVE',
    report: { rules: [{ kind: 'added', rule_id: 'limit' }] } } as PolicyRelease;
  const since = '2026-01-02T00:00:00Z';
  const hit: AuditEvent = { tenant_id: 'A', action_id: 'first', tool: 'credit', policy_version: 'v2', event_type: 'action.evaluated',
    occurred_at: since, details: { shadow_mode: false }, matched_rules: ['limit'] };
  const miss = { ...hit, details: { shadow_mode: true } };
  const controller = new AbortController();
  const progress: MatchProgress[] = [];
  const changed = (p: MatchProgress) => { progress.push(p); };
  const offsets: number[] = [];
  const load = async (offset: number) => {
    offsets.push(offset);
    return { order: 'asc' as const, events: offset < 1100 ? Array<AuditEvent>(100).fill(miss) : [hit, { ...hit, action_id: 'later' }], total: 2500 };
  };
  await findLiveHit('A', release, since, 0, controller.signal, load, changed);
  assert.equal(offsets.length, 10);
  assert.deepEqual(progress.at(-1), { offset: 1000, done: false, id: undefined });
  await findLiveHit('A', release, since, 1000, controller.signal, load, changed);
  assert.deepEqual(offsets.slice(10), [1000, 1100]);
  assert.equal(progress.at(-1)?.id, 'first');
  assert.equal(progress.at(-1)?.done, true);
  await assert.rejects(findLiveHit('A', release, since, 0, controller.signal, async () => ({ events: [hit], total: 20 }), changed));
  await assert.rejects(findLiveHit('A', release, since, 0, controller.signal, async () => ({ order: 'asc', events: [], total: 20 }), changed));
  await findLiveHit('A', release, since, 0, controller.signal, async () => {
    controller.abort();
    return { order: 'asc', events: [hit], total: 1 };
  }, changed);
  assert.equal(progress.length, 12, 'aborted response must not replace a newer result');
});

test('first active match excludes earlier activations, shadow, other tenants, tools and unchanged rules', () => {
  const release = { tool: 'credit', policy_version: 'v2', state: 'ACTIVE',
    report: {rules: [{kind:'added',rule_id:'limit'}, {kind:'removed',rule_id:'old'}]} } as PolicyRelease;
  const since = '2026-01-02T00:00:00Z';
  const ev = { tenant_id:'A', action_id:'first', tool:'credit', policy_version:'v2', event_type:'action.evaluated',
    occurred_at:'2026-01-03T00:00:00Z', details:{shadow_mode:false}, matched_rules:['limit'] };
  const excluded = [{tenant_id:'B'}, {tool:'other'}, {policy_version:'v1'}, {details:{shadow_mode:true}}, {event_type:'shadow'},
    {matched_rules:['old']}, {occurred_at:'2026-01-01T00:00:00Z'}].map(x=>({...ev,...x,action_id:'wrong'}));
  assert.equal(firstLiveHit(excluded,'A',release,since),undefined);
  assert.equal(firstLiveHit([{...ev,action_id:'latest'},ev,...excluded],'A',release,since),'first');
});

test('money comparisons use the selected integer unit without rounding or JS precision loss', () => {
  for (const [input, output] of [['4.99','499'], ['5','500'], ['5.01','501'], ['-0.01','-1'], ['90071992547409.93','9007199254740993']]) {
    assert.equal(storedUnits(input, 2), output);
  }
  for (const raw of ['5.001', '1e3', '92233720368547758.08', ' 5', '', '0xff', '9'.repeat(1024)]) assert.equal(storedUnits(raw, 2), undefined);
  assert.equal(storedUnits('1.2', 0), undefined);
  assert.equal(storedUnits('1', -1), undefined);
  assert.equal(storedUnits('9223372036854775807', 0), '9223372036854775807');
});

test('currency constraints use the same declared source; version and retry counters are unitless', () => {
  const names = ['payout', 'refund', 'subtotal', 'fee', 'credit', 'cost', 'limit', 'unknown_units'];
  const counters = ['minor_version', 'retry_balance'];
  const integers = Object.fromEntries([...names, ...counters].map(name => [name, 1]));
  const properties = Object.fromEntries(Object.keys(integers).map(name => [name, {type:'integer'}]));
  const action = {tool:'payment', loaded:true, arguments:{properties:{...properties, currency:{type:'string'}}},
    facts:['total','currency']} as unknown as ActionInfo;
  const it = {tool_name:'payment', action:{arguments:{...integers, currency:'USD'}},
    fact_snapshot:{total:5, currency:'JPY'}} as unknown as IntentSummary;
  const fields = recordFields(action, it);
  assert.deepEqual(fields.filter(f => f.currency === 'USD').map(f => f.name), names);
  assert.deepEqual(fields.filter(f => !f.currency).map(f => f.name), counters);
  assert.deepEqual(fields.filter(f => f.currency === 'JPY').map(f => f.name), ['total']);
  assert.deepEqual(recordFields(action, {...it, fact_snapshot:{total:5}}).filter(f => f.source === 'facts'), []);
  assert.deepEqual(recordFields({...action, facts:['total']}, it).filter(f => f.source === 'facts'), []);
  const unitless = {...action, facts:['value_minor', ...counters]};
  assert.deepEqual(recordFields(unitless, {...it, fact_snapshot:{value_minor:12, minor_version:2, retry_balance:3}})
    .filter(f => f.source === 'facts').map(f => f.name), counters);
  const bad = {...it, action:{arguments:{...integers, currency:'usd'}}} as unknown as IntentSummary;
  assert.deepEqual(recordFields(action, bad).filter(f => f.source === 'arguments').map(f => f.name), counters);
});

test('only schema-backed and retained fields; never reuse raw values as defaults', () => {
  const args = {order_id:'private', customer_name:'private', sql:'private', contact_email:'private', token:'private',
    amount_minor:500, currency:'USD', created_at:'private', code:'[REDACTED]', secret:'private', summary:'private',
    missing:null, level:'private', quantity:1.5, huge:2**57, wrong:'12', valid:true, extra:'undeclared',
    order_number:123456, order_no:'private', note:'private', recipient:'private', remark:'private', category:'retail'};
  const properties = Object.fromEntries(Object.entries(args).filter(([n]) => n !== 'extra').map(([n,v]) =>
    [n,{type: typeof v === 'number' || n === 'wrong' ? 'integer' : typeof v}]));
  Object.assign(properties.category, {enum:['retail','wholesale']});
  Object.assign(properties.note, {enum:['private']});
  const action = {tool:'credit',loaded:true,arguments:{properties},facts:['verified','owner_id','amount_minor','category']} as ActionInfo;
  const it = {tool_name:'credit', action:{arguments:args}, fact_snapshot:{verified:true,owner_id:'private',amount_minor:5,unavailable:2,category:'private'}} as unknown as IntentSummary;
  const fields = recordFields(action,it);
  assert.deepEqual(fields.map(f=>f.name),['amount_minor','valid','category','verified']);
  assert.deepEqual(fields[2].choices, ['retail','wholesale']);
  assert.equal(fields[0].currency,'USD');
  assert(!JSON.stringify(fields).includes('private'));
  assert.deepEqual(recordFields({...action, tool:'other'},it),[]);
  args.currency = '';
  assert(!recordFields(action,it).some(f=>f.name==='amount_minor'));
});
