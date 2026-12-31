import assert from 'node:assert/strict';
import { test } from 'node:test';
import { GOVERNANCE } from '../src/i18n/governance';
import { parse } from 'yaml';
import { createPolicyRule } from '../src/components/PolicyEditor';
import { mergeRuleYAML } from '../src/ruleYaml';
import {
  parseConditionToVisual,
  ruleSummaryToEditable,
  serializePolicyYAML,
  serializeVisualClauses,
  summarizeReplayReport,
  summarizeRuleTrigger,
} from '../src/policyBuilder';
import type { ActionInfo, ReplayReport, RuleSummary } from '../src/types';

test('parseConditionToVisual round-trips simple arguments, facts, counters, usage, and identity expressions', () => {
  const cases = [
    'action.arguments["amount"] >= 5000',
    'facts["environment"] == "prod" && facts["estimated_rows"] > 50',
    'counters["actor_10m"] >= 5 || usage["actor_day_amount"] > 1000',
    'context.actor.id != "user_bot" && action.arguments["env"] in ["prod", "staging"]',
    'facts["customer_active"] == true',
    'action.target.id == "db_prod_orders"',
    'action.arguments["code"] in ["100", "200"]',
    'facts["level"] in [100, 200]',
  ];

  for (const expr of cases) {
    const parsed = parseConditionToVisual(expr);
    assert.ok(parsed, `expected lossless visual parse for: ${expr}`);
    const reserialized = serializeVisualClauses(parsed.combinator, parsed.clauses);
    assert.equal(reserialized, expr);
  }
});

test('complex CEL expressions fail closed into advanced mode and are preserved verbatim on YAML serialization', () => {
  const complexExpressions = [
    'sql_op(action.arguments["sql"]) in ["DROP", "TRUNCATE", "UNKNOWN"]',
    'sql_op(action.arguments["sql"]) != "SELECT" && !sql_has_where(action.arguments["sql"])',
    'inspect.statement == "DELETE" && !inspect.has_where',
    'usage["actor_day_amount"] + action.arguments["amount"] > 1000',
    'action.arguments["amount"] > facts["remaining_refundable_minor"]',
    '(facts["a"] == 1 || facts["b"] == 2) && facts["c"] == 3',
    '!facts["order_exists"]',
    'idempotency_key_seen',
    'facts["code"] in ["", " A "]',
  ];

  for (const expr of complexExpressions) {
    assert.equal(parseConditionToVisual(expr), null, `must NOT decompose complex CEL: ${expr}`);
    const summary: RuleSummary = {
      id: 'complex-rule',
      decision: 'deny',
      reason_code: 'COMPLEX_BLOCK',
      condition: expr,
    };
    const editable = ruleSummaryToEditable(summary);
    assert.equal(editable.mode, 'advanced');
    assert.equal(editable.rawCondition, expr);

    const yaml = serializePolicyYAML({
      toolName: 'execute_sql',
      toolVersion: '1',
      rules: [editable],
    });
    assert.ok(yaml.includes(JSON.stringify(expr)), `advanced CEL must be emitted verbatim: ${yaml}`);
  }
});

test('visual add, edit, move and delete retain original conditions, approval inheritance and comments', () => {
  const source = `# original source
tool: {name: credit, version: "1"}
disallow_self_approval: true
policies:
  - {id: red, condition: 'action.arguments["code"] in ["100", "200"]', decision: deny, reason_code: RED}
  - id: complex # keep review
    condition: |-
      (facts["ok"] == true && action.arguments["units"] > 1)
      || action.arguments["units"] > 100
    decision: approve
    reason_code: REVIEW
    approval_steps: [{mode: all, members: [alice, bob]}]
    notify: [ops]
  - {id: exception, condition: 'true', decision: approve, approval_route: ops, reason_code: EX, disallow_self_approval: false}
`;
  const original = parse(source);
  const rows = original.policies.map((r: RuleSummary) => ruleSummaryToEditable({...r, disallow_self_approval:r.id==='complex'}));
  const serialize = (rules: typeof rows) => serializePolicyYAML({toolName:'credit', toolVersion:'1', rules});
  const add = createPolicyRule(rows, {approval_routes:['ops'], arguments:{properties:{units:{type:'integer'}}}} as ActionInfo);
  const next = [...rows,add];
  const appended = mergeRuleYAML(source, 'policies', rows, next, serialize);
  assert.ok(appended.startsWith(source));
  assert.equal(parse(appended).policies.at(-1).disallow_self_approval, true);
  const renamed = mergeRuleYAML(appended,'policies',next,[...rows,{...add,id:'approved_by_ops'}],serialize);
  assert.ok(renamed.startsWith(source));
  assert.equal(parse(renamed).policies.at(-1).id,'approved_by_ops');
  const override = mergeRuleYAML(source,'policies',rows,[rows[0],{...rows[1],disallow_self_approval:false},rows[2]],serialize);
  assert.equal(parse(override).policies[1].disallow_self_approval,false);
  assert.ok(override.includes('# keep review'));
  const changed = [{...rows[0],reason_code:'UPDATED'},...next.slice(1)];
  const edited = mergeRuleYAML(appended, 'policies', next, changed, serialize);
  assert.ok(edited.includes('# keep review'));
  assert.equal(parse(edited).disallow_self_approval,true);
  assert.deepEqual(parse(edited).policies[0], {...original.policies[0],reason_code:'UPDATED'});
  assert.deepEqual(parse(edited).policies.slice(1,3),original.policies.slice(1));
  const sorted = [changed[1],changed[0],changed[2]];
  const removed = mergeRuleYAML(edited, 'policies', changed, sorted, serialize);
  assert.deepEqual(parse(removed).policies[0],original.policies[1]);
  assert.throws(()=>mergeRuleYAML(removed,'policies',next,changed,serialize));
});

test('replacing the local gate placeholder drops its metadata; ordinary renames keep it', () => {
  const source = `# keep document
tool: {name: local_gate, version: "1"}
policies:
  - id: unconfigured # placeholder only
    decision: deny
    condition: 'true'
    reason_code: UNCONFIGURED
    extra_setting: old
`;
  const before = [ruleSummaryToEditable(parse(source).policies[0])];
  const next = [{...before[0], id:'first', reason_code:'FIRST'}];
  const serialize = (rules: typeof before) => serializePolicyYAML({toolName:'local_gate',toolVersion:'1',rules});
  const added = mergeRuleYAML(source, 'policies', before, next, serialize, {replaceAt:0});
  assert.deepEqual(parse(added).policies, parse(serialize(next)).policies);
  assert.match(added, /# keep document/);
  assert.doesNotMatch(added, /placeholder only|extra_setting|unconfigured/);
  const renamed = mergeRuleYAML(source, 'policies', before, next, serialize);
  assert.match(renamed, /# placeholder only/);
  assert.equal(parse(renamed).policies[0].extra_setting, 'old');
});

test('require rules round-trip cleanly without converting to fake condition strings', () => {
  const summary: RuleSummary = {
    id: 'require-facts',
    decision: 'deny',
    reason_code: 'MISSING_FACTS',
    require: ['order_exists', 'customer_active'],
  };
  const editable = ruleSummaryToEditable(summary);
  assert.equal(editable.mode, 'require');
  assert.deepEqual(editable.require, ['order_exists', 'customer_active']);

  const yaml = serializePolicyYAML({
    toolName: 'refund_order',
    toolVersion: '1',
    rules: [editable],
  });
  assert.ok(yaml.includes('require: [order_exists, customer_active]'));
  assert.ok(!yaml.includes('condition:'));
});

test('serializePolicyYAML omits approval_route and disallow_self_approval on non-approve rules', () => {
  const yaml = serializePolicyYAML({
    toolName: 'refund_order',
    toolVersion: '1',
    rules: [
      {
        id: 'allow-small',
        decision: 'allow',
        reason_code: 'SMALL_REFUND',
        approval_route: 'should_not_emit',
        disallow_self_approval: true,
        notify: ['finance-ops'],
        mode: 'visual',
        combinator: 'AND',
        clauses: [{ namespace: 'arguments', key: 'amount', operator: '<=', valueKind: 'number', value: '500' }],
        require: [],
        rawCondition: '',
      },
      {
        id: 'approve-large',
        decision: 'approve',
        reason_code: 'LARGE_REFUND',
        approval_route: 'finance',
        disallow_self_approval: true,
        notify: [],
        mode: 'visual',
        combinator: 'AND',
        clauses: [{ namespace: 'arguments', key: 'amount', operator: '>', valueKind: 'number', value: '500' }],
        require: [],
        rawCondition: '',
      },
    ],
  });

  assert.ok(!yaml.includes('should_not_emit'));
  assert.ok(yaml.includes('approval_route: finance'));
  assert.ok(yaml.includes('disallow_self_approval: true'));
  assert.ok(yaml.includes('notify: [finance-ops]'));
});

test('summarizeRuleTrigger flags numeric rules and never invents currency units', () => {
  const G = GOVERNANCE.en.policies;
  const labels = {
    summaryRequire: G.summaryRequire,
    summaryAdvanced: G.summaryAdvanced,
    summaryAnd: G.summaryAnd,
    summaryOr: G.summaryOr,
  };

  const numSummary = summarizeRuleTrigger(
    { condition: 'action.arguments["amount"] >= 5000' },
    labels,
  );
  assert.equal(numSummary.isAdvanced, false);
  assert.equal(numSummary.usesNumeric, true);
  assert.equal(numSummary.text, 'arguments.amount >= 5000');
  assert.ok(!/[¥$元分]/.test(numSummary.text));

  const advSummary = summarizeRuleTrigger(
    { condition: 'sql_op(action.arguments["sql"]) == "DELETE"' },
    labels,
  );
  assert.equal(advSummary.isAdvanced, true);
  assert.equal(advSummary.text, 'Uses an advanced condition');
  assert.ok(!advSummary.text.includes('sql_op'));
});

test('summarizeReplayReport computes real decision, approval, notify, and invalid breakdowns', () => {
  const report: ReplayReport = {
    total: 4,
    changed: 3,
    results: [
      {
        case: 'c1',
        changed: true,
        baseline: { decision: 'allow', reason_code: 'OK', policy_version: 'v1', matched_rules: ['r1'], cel_cost: 2 },
        candidate: { decision: 'approve', reason_code: 'REV', policy_version: 'v2', matched_rules: ['r2'], approval_routes: ['finance'], cel_cost: 2 },
      },
      {
        case: 'c2',
        changed: true,
        baseline: { decision: 'approve', reason_code: 'REV', policy_version: 'v1', matched_rules: ['r2'], approval_routes: ['finance'], notify_channels: ['ops'], cel_cost: 2 },
        candidate: { decision: 'approve', reason_code: 'REV', policy_version: 'v2', matched_rules: ['r2'], approval_routes: ['finance', 'security'], notify_channels: ['ops', 'sec'], cel_cost: 2 },
      },
      {
        case: 'c3',
        changed: false,
        baseline: { decision: 'deny', reason_code: 'INVALID_ACTION', policy_version: 'v1', matched_rules: [], cel_cost: 0 },
        candidate: { decision: 'deny', reason_code: 'INVALID_ACTION', policy_version: 'v2', matched_rules: [], cel_cost: 0 },
      },
      {
        case: 'c4',
        changed: true,
        baseline: { decision: 'allow', reason_code: 'OK', policy_version: 'v1', matched_rules: ['r1'], notify_channels: ['a'], cel_cost: 2 },
        candidate: { decision: 'allow', reason_code: 'OK', policy_version: 'v2', matched_rules: ['r1'], notify_channels: ['b'], cel_cost: 2 },
      },
    ],
  };

  const b = summarizeReplayReport(report);
  assert.equal(b.total, 4);
  assert.equal(b.changed, 3);
  assert.equal(b.decisionChanges, 1);
  assert.equal(b.approvalChanges, 2);
  assert.equal(b.notifyChanges, 2);
  assert.equal(b.invalidCount, 1);
});

test('all 4 governance locales (en, zh, ja, ko) define non-empty strings across all sections', () => {
  const walk = (obj: unknown, path: string): void => {
    assert.ok(obj && typeof obj === 'object', `expected object at ${path}`);
    for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
      const next = `${path}.${k}`;
      if (typeof v === 'string') {
        assert.ok(v.trim().length > 0, `empty translation at ${next}`);
      } else {
        walk(v, next);
      }
    }
  };
  for (const lang of ['en', 'zh', 'ja', 'ko'] as const) {
    walk(GOVERNANCE[lang], lang);
  }
});

test('named approvals preserve ordered any/all steps and independent notifications', () => {
  const steps = [{ mode: 'any' as const, members: ['bob', 'alice'] }, { mode: 'all' as const, members: ['finance', 'security'] }];
  const rule = ruleSummaryToEditable({
    id: 'review', decision: 'approve', reason_code: 'REVIEW', condition: 'true',
    approval_steps: steps, notify: ['alerts'], disallow_self_approval: true,
  });
  const serialize = () => serializePolicyYAML({ toolName: 'deploy', toolVersion: '1', rules: [rule] });
  assert.ok(serialize().includes('approval_steps: ' + JSON.stringify(steps)));
  assert.ok(serialize().includes('notify: [alerts]'));
  assert.ok(serialize().includes('disallow_self_approval: true'));
  assert.ok(!serialize().includes('approval_route:'));
  rule.decision = 'deny';
  assert.ok(!serialize().includes('approval_steps:'));
  assert.ok(serialize().includes('notify: [alerts]'));
});
