import { AlertTriangle, ArrowDown, ArrowUp, Plus, Trash2 } from 'lucide-react';
import { useState } from 'react';
import { firstStep, MemberApprovals, type useMemberDirectory } from './MemberApprovals';
import { useCatalog } from '../i18n/catalog';
import { fill } from '../i18n';
import { useGovernance } from '../i18n/governance';
import {
  IDENTITY_FIELDS,
  VISUAL_OPERATORS,
  parseConditionToVisual,
  serializeVisualClauses,
  slugifyPolicyRuleId,
  type ConditionCombinator,
  type EditablePolicyRule,
  type FieldNamespace,
  type RuleEditMode,
  type ValueKind,
  type VisualClause,
  type VisualOperator,
} from '../policyBuilder';
import type { ActionInfo, ActivePolicy, Decision } from '../types';

const DECISIONS: Decision[] = ['allow', 'approve', 'quarantine', 'deny'];

interface PolicyEditorProps {
  rules: EditablePolicyRule[];
  directory: ReturnType<typeof useMemberDirectory>;
  actionInfo?: ActionInfo;
  activePolicy?: ActivePolicy;
  disabled?: boolean;
  onChange: (next: EditablePolicyRule[]) => void;
}

function defaultClause(actionInfo?: ActionInfo, activePolicy?: ActivePolicy): VisualClause {
  const argKeys = Object.keys(actionInfo?.arguments?.properties || {});
  if (argKeys.length > 0) {
    const key = argKeys[0];
    const prop = actionInfo?.arguments?.properties[key];
    const isNum = prop?.type === 'integer' || prop?.type === 'number';
    const isBool = prop?.type === 'boolean';
    return {
      namespace: 'arguments',
      key,
      operator: isNum ? '>' : '==',
      valueKind: isNum ? 'number' : isBool ? 'boolean' : 'string',
      value: isNum ? '0' : isBool ? 'true' : '',
    };
  }
  const factKey = actionInfo?.facts?.[0];
  if (factKey) {
    return { namespace: 'facts', key: factKey, operator: '==', valueKind: 'boolean', value: 'true' };
  }
  const limitKey = activePolicy?.limits?.[0]?.name;
  if (limitKey) {
    return { namespace: 'usage', key: limitKey, operator: '>', valueKind: 'number', value: '0' };
  }
  return { namespace: 'identity', key: 'context.actor.id', operator: '==', valueKind: 'string', value: '' };
}

export function createPolicyRule(
  rules: EditablePolicyRule[],
  actionInfo?: ActionInfo,
  activePolicy?: ActivePolicy,
) {
  let n = rules.length + 1;
  while (rules.some((r) => r.id === `custom-rule-${n}`)) n++;
  const members = !!(activePolicy?.member_approvals ?? actionInfo?.member_approvals);
  const next: EditablePolicyRule = {
    id: `custom-rule-${n}`,
    decision: members || actionInfo?.approval_routes?.length ? 'approve' : 'deny',
    reason_code: `CUSTOM_RULE_${n}`,
    approval_route: members ? '' : actionInfo?.approval_routes?.[0] || '',
    approval_steps: members ? [firstStep()] : undefined,
    disallow_self_approval: !!(members || actionInfo?.approval_routes?.length),
    notify: [],
    mode: 'visual',
    combinator: 'AND',
    clauses: [defaultClause(actionInfo, activePolicy)],
    require: [],
    rawCondition: '',
  };
  return next;
}

export function focusRule(index: number) {
  requestAnimationFrame(() => {
    const section = document.getElementById('rule-' + index);
    section?.scrollIntoView({ block: 'center' });
    section?.querySelector<HTMLElement>('select, input')?.focus({ preventScroll: true });
  });
}

export function PolicyEditor({ rules, directory, actionInfo, activePolicy, disabled, onChange }: PolicyEditorProps) {
  const G = useGovernance().policies;
  const c = useCatalog();
  const members = !!(activePolicy?.member_approvals ?? actionInfo?.member_approvals);
  const forbidSelf = (activePolicy?.approval?.allow_self_approval ?? actionInfo?.allow_self_approval) === false;
  const [parseWarningIdx, setParseWarningIdx] = useState<number | null>(null);

  const argProps = actionInfo?.arguments?.properties || {};
  const argKeys = Object.keys(argProps);
  const factKeys = actionInfo?.facts || [];
  const limitKeys = (activePolicy?.limits || []).map((l) => l.name);

  const patchRule = (index: number, patch: Partial<EditablePolicyRule>) => {
    setParseWarningIdx(null);
    onChange(
      rules.map((r, i) => {
        if (i !== index) return r;
        const merged = { ...r, ...patch };
        if (merged.decision !== 'approve') {
          merged.approval_route = '';
          merged.approval_steps = undefined;
          merged.disallow_self_approval = false;
        }
        return merged;
      }),
    );
  };

  const switchRuleMode = (index: number, nextMode: RuleEditMode) => {
    const cur = rules[index];
    if (cur.mode === nextMode) return;
    if (nextMode === 'visual') {
      if (cur.mode === 'advanced') {
        const parsed = parseConditionToVisual(cur.rawCondition);
        if (!parsed) {
          setParseWarningIdx(index);
          return;
        }
        patchRule(index, {
          mode: 'visual',
          combinator: parsed.combinator,
          clauses: parsed.clauses,
        });
        return;
      }
      patchRule(index, {
        mode: 'visual',
        combinator: 'AND',
        clauses: cur.clauses.length ? cur.clauses : [defaultClause(actionInfo, activePolicy)],
      });
      return;
    }
    if (nextMode === 'require') {
      patchRule(index, {
        mode: 'require',
        require: cur.require.length ? cur.require : factKeys.slice(0, 1),
      });
      return;
    }
    // Switching to advanced preserves current condition text cleanly.
    const raw =
      cur.mode === 'visual' && cur.clauses.length > 0
        ? serializeVisualClauses(cur.combinator, cur.clauses)
        : cur.rawCondition || 'true';
    patchRule(index, { mode: 'advanced', rawCondition: raw });
  };

  const addRule = () => {
    const next = createPolicyRule(rules, actionInfo, activePolicy);
    focusRule(rules.length);
    onChange([...rules, next]);
  };

  const moveRule = (index: number, delta: -1 | 1) => {
    const target = index + delta;
    if (target < 0 || target >= rules.length) return;
    const copy = [...rules];
    const [item] = copy.splice(index, 1);
    copy.splice(target, 0, item);
    onChange(copy);
  };

  const removeRule = (index: number) => {
    setParseWarningIdx(null);
    onChange(rules.filter((_, i) => i !== index));
  };

  const patchClause = (ruleIdx: number, clauseIdx: number, patch: Partial<VisualClause>) => {
    const cur = rules[ruleIdx];
    const nextClauses = cur.clauses.map((c, i) => {
      if (i !== clauseIdx) return c;
      const merged = { ...c, ...patch };
      if (patch.operator === 'in') {
        merged.listKind = c.valueKind === 'number' ? 'number' : 'string';
        merged.valueKind = 'list';
      } else if (patch.operator && c.operator === 'in') {
        merged.valueKind =
          merged.namespace === 'arguments' &&
          (argProps[merged.key]?.type === 'integer' || argProps[merged.key]?.type === 'number')
            ? 'number'
            : 'string';
      }
      if (patch.operator && ['>', '>=', '<', '<='].includes(patch.operator) && merged.valueKind !== 'number') {
        merged.valueKind = 'number';
        if (!/^-?\d+(\.\d+)?$/.test(merged.value.trim())) merged.value = '0';
      }
      return merged;
    });
    patchRule(ruleIdx, { clauses: nextClauses });
  };

  const onFieldPick = (ruleIdx: number, clauseIdx: number, encoded: string) => {
    const sep = encoded.indexOf(':');
    if (sep < 0) return;
    const ns = encoded.slice(0, sep) as FieldNamespace;
    const key = encoded.slice(sep + 1);
    const cur = rules[ruleIdx].clauses[clauseIdx];
    let nextKind: ValueKind = cur.valueKind;
    let nextVal = cur.value;
    if (cur.operator !== 'in') {
      if (ns === 'arguments') {
        const typ = argProps[key]?.type;
        if (typ === 'integer' || typ === 'number') {
          nextKind = 'number';
          if (!/^-?\d+(\.\d+)?$/.test(nextVal.trim())) nextVal = '0';
        } else if (typ === 'boolean') {
          nextKind = 'boolean';
          nextVal = nextVal === 'false' ? 'false' : 'true';
        } else {
          nextKind = 'string';
        }
      } else if (ns === 'usage' || ns === 'counters') {
        nextKind = 'number';
        if (!/^-?\d+(\.\d+)?$/.test(nextVal.trim())) nextVal = '0';
      } else if (ns === 'identity') {
        nextKind = 'string';
      }
    }
    const listKind = ns === 'usage' || ns === 'counters' || (ns === 'arguments' && ['integer','number'].includes(argProps[key]?.type)) ? 'number' : 'string';
    patchClause(ruleIdx, clauseIdx, { namespace: ns, key, valueKind: nextKind, value: nextVal,
      ...(cur.operator === 'in' ? { listKind } : {}) });
  };

  const toggleRequireFact = (ruleIdx: number, fact: string) => {
    const cur = rules[ruleIdx].require;
    const next = cur.includes(fact) ? cur.filter((x) => x !== fact) : [...cur, fact];
    patchRule(ruleIdx, { require: next });
  };

  return (
    <fieldset disabled={disabled} className="space-y-3">
      {rules.map((rule, idx) => {
        const hasNumericClause = rule.mode === 'visual' && rule.clauses.some((c) => c.valueKind === 'number');
        return (
          <section id={'rule-' + idx} key={idx} className="card space-y-3 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-2.5">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-xs font-semibold text-slate-500">
                  {fill(G.ruleCardTitle, { n: idx + 1 })}
                </span>
                <code className="font-mono text-xs text-slate-700">{rule.id}</code>
                {rule.mode === 'advanced' && (
                  <span className="inline-flex items-center gap-1 rounded-[4px] border border-amber-300 bg-amber-50 px-2 py-0.5 font-mono text-[11px] font-semibold text-amber-900">
                    <AlertTriangle size={11} aria-hidden="true" />
                    {G.advancedBadge}
                  </span>
                )}
              </div>
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  title={G.moveUpBtn}
                  aria-label={G.moveUpBtn}
                  disabled={idx === 0}
                  onClick={() => moveRule(idx, -1)}
                  className="icon-button"
                >
                  <ArrowUp size={14} />
                </button>
                <button
                  type="button"
                  title={G.moveDownBtn}
                  aria-label={G.moveDownBtn}
                  disabled={idx === rules.length - 1}
                  onClick={() => moveRule(idx, 1)}
                  className="icon-button"
                >
                  <ArrowDown size={14} />
                </button>
                <button
                  type="button"
                  onClick={() => removeRule(idx)}
                  disabled={rules.length <= 1}
                  className="btn-quiet !min-h-[1.875rem] !px-2.5 text-xs text-slate-600 hover:text-[#dc2626]"
                >
                  <Trash2 size={13} aria-hidden="true" />
                  {G.removeRuleBtn}
                </button>
              </div>
            </div>

            {/* Core decision & metadata */}
            <div className="grid gap-3 sm:grid-cols-3">
              <div>
                <label className="label">{G.decisionLabel}</label>
                <select
                  value={rule.decision}
                  onChange={(e) => {
                    const dec = e.target.value as Decision;
                    patchRule(idx, {
                      decision: dec,
                      approval_route: dec === 'approve' && !members ? actionInfo?.approval_routes?.[0] || '' : '',
                      approval_steps: dec === 'approve' && members ? [firstStep()] : undefined,
                      disallow_self_approval: dec === 'approve',
                    });
                  }}
                  className="input"
                >
                  {DECISIONS.map((d) => (
                    <option key={d} value={d}>
                      {G.decisions[d] || d}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="label">{G.reasonCodeLabel}</label>
                <input
                  value={rule.reason_code}
                  onChange={(e) => patchRule(idx, { reason_code: e.target.value.replace(/[^a-zA-Z0-9_-]/g, '') })}
                  className="input font-mono text-xs"
                />
              </div>
              <div>
                <label className="label">{G.ruleIdLabel}</label>
                <input
                  value={rule.id}
                  onChange={(e) => patchRule(idx, { id: e.target.value.replace(/[^a-zA-Z0-9_-]/g, '') })}
                  onBlur={() => {
                    if (!rule.id.trim()) patchRule(idx, { id: slugifyPolicyRuleId(rule.reason_code, idx + 1) });
                  }}
                  className="input font-mono text-xs"
                />
              </div>
            </div>

            {rule.decision === 'approve' && (
              <fieldset disabled={disabled} className="min-w-0 space-y-3 rounded-[5px] border border-border bg-[#fafafa] p-3">
                {members ? <div className="review-toggle" role="group" aria-label={c('approvers')}>
                  <button type="button" aria-pressed={!!rule.approval_steps}
                    onClick={() => !rule.approval_steps && patchRule(idx, { approval_steps: [firstStep()], disallow_self_approval: true })}>{c('byMember')}</button>
                  <button type="button" aria-pressed={!rule.approval_steps}
                    onClick={() => rule.approval_steps && patchRule(idx, { approval_steps: undefined })}>{c('byRoute')}</button>
                </div> : <p className="text-xs text-slate-500">{c('sharedPolicy')}</p>}
                {rule.approval_steps ? <MemberApprovals source={directory} steps={rule.approval_steps}
                  onChange={steps => patchRule(idx, { approval_steps: steps })}/> : <div>
                  <label className="label" htmlFor={`route-${idx}`}>{G.approvalRouteLabel}</label>
                  <input
                    id={`route-${idx}`} value={rule.approval_route}
                    onChange={(e) =>
                      patchRule(idx, { approval_route: e.target.value.replace(/[^a-zA-Z0-9_-]/g, '') })
                    }
                    placeholder={G.approvalRoutePlaceholder}
                    list={`routes-${idx}`}
                    className="input !bg-white font-mono text-xs"
                  />
                  {!!actionInfo?.approval_routes?.length && (
                    <datalist id={`routes-${idx}`}>
                      {actionInfo.approval_routes.map((r) => (
                        <option key={r} value={r} />
                      ))}
                    </datalist>
                  )}
                </div>}
                <label className="inline-flex min-h-[2.125rem] cursor-pointer items-center gap-2 text-xs font-medium text-slate-800">
                  <input
                    type="checkbox"
                    disabled={forbidSelf} checked={forbidSelf || rule.disallow_self_approval}
                    onChange={(e) => patchRule(idx, { disallow_self_approval: e.target.checked })}
                    className="h-4 w-4 accent-accent-600"
                  />
                  {G.disallowSelfLabel}
                </label>
              </fieldset>
            )}

            {/* Condition section */}
            <div className="space-y-2.5 rounded-[5px] border border-border bg-[#fafafa] p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-semibold text-slate-700">{G.conditionModeLabel}</span>
                <div className="inline-flex flex-wrap gap-1">
                  {(['visual', 'require', 'advanced'] as RuleEditMode[]).map((m) => (
                    <button
                      key={m}
                      type="button"
                      onClick={() => switchRuleMode(idx, m)}
                      className={`rounded-[4px] border px-2.5 py-1 text-xs font-medium transition ${
                        rule.mode === m
                          ? 'border-slate-900 bg-slate-900 text-white'
                          : 'border-border bg-white text-slate-700 hover:border-slate-400'
                      }`}
                    >
                      {m === 'visual' ? G.modeVisual : m === 'require' ? G.modeRequire : G.modeAdvanced}
                    </button>
                  ))}
                </div>
              </div>

              {parseWarningIdx === idx && (
                <p className="rounded-[5px] border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-900">
                  {G.cannotParseToVisual}
                </p>
              )}

              {rule.mode === 'visual' && (
                <div className="space-y-2.5">
                  {rule.clauses.length > 1 && (
                    <div className="flex items-center gap-2">
                      <label className="text-xs font-medium text-slate-600">{G.combinatorLabel}</label>
                      <select
                        value={rule.combinator}
                        onChange={(e) => patchRule(idx, { combinator: e.target.value as ConditionCombinator })}
                        className="input !mt-0 !w-auto !bg-white text-xs"
                      >
                        <option value="AND">{G.combinatorAnd}</option>
                        <option value="OR">{G.combinatorOr}</option>
                      </select>
                    </div>
                  )}

                  {rule.clauses.map((clause, cIdx) => {
                    const knownKey =
                      (clause.namespace === 'arguments' && argKeys.includes(clause.key)) ||
                      (clause.namespace === 'facts' && factKeys.includes(clause.key)) ||
                      (clause.namespace === 'usage' && limitKeys.includes(clause.key)) ||
                      (clause.namespace === 'identity' &&
                        (IDENTITY_FIELDS as readonly string[]).includes(clause.key));
                    const selectValue = knownKey
                      ? `${clause.namespace}:${clause.key}`
                      : `${clause.namespace}:__custom__`;
                    return (
                      <div
                        key={cIdx}
                        className="grid items-end gap-2 rounded-[5px] border border-border bg-white p-2.5 lg:grid-cols-[minmax(0,1.4fr)_auto_minmax(0,1.2fr)_auto]"
                      >
                        <div className="space-y-1.5">
                          <label className="label text-xs">{G.fieldLabel}</label>
                          <select
                            value={selectValue}
                            onChange={(e) => {
                              const val = e.target.value;
                              if (val.endsWith(':__custom__')) {
                                const ns = val.split(':')[0] as FieldNamespace;
                                patchClause(idx, cIdx, { namespace: ns, key: '' });
                              } else {
                                onFieldPick(idx, cIdx, val);
                              }
                            }}
                            className="input !mt-0 text-xs"
                          >
                            {argKeys.length > 0 && (
                              <optgroup label={G.fieldGroups.arguments}>
                                {argKeys.map((k) => (
                                  <option key={`arguments:${k}`} value={`arguments:${k}`}>
                                    arguments.{k} ({argProps[k].type})
                                  </option>
                                ))}
                              </optgroup>
                            )}
                            {factKeys.length > 0 && (
                              <optgroup label={G.fieldGroups.facts}>
                                {factKeys.map((k) => (
                                  <option key={`facts:${k}`} value={`facts:${k}`}>
                                    facts.{k}
                                  </option>
                                ))}
                              </optgroup>
                            )}
                            {limitKeys.length > 0 && (
                              <optgroup label={G.fieldGroups.usage}>
                                {limitKeys.map((k) => (
                                  <option key={`usage:${k}`} value={`usage:${k}`}>
                                    usage.{k}
                                  </option>
                                ))}
                              </optgroup>
                            )}
                            <optgroup label={G.fieldGroups.counters}>
                              <option value="counters:__custom__">counters[…]</option>
                            </optgroup>
                            <optgroup label={G.fieldGroups.identity}>
                              {IDENTITY_FIELDS.map((idField) => (
                                <option key={`identity:${idField}`} value={`identity:${idField}`}>
                                  {G.fieldLabels[idField] || idField}
                                </option>
                              ))}
                            </optgroup>
                          </select>
                          {!knownKey && (
                            <input
                              value={clause.key}
                              onChange={(e) =>
                                patchClause(idx, cIdx, { key: e.target.value.replace(/[^a-zA-Z0-9_.-]/g, '') })
                              }
                              placeholder={G.customKeyPlaceholder}
                              className="input !mt-0 font-mono text-xs"
                            />
                          )}
                        </div>

                        <div>
                          <label className="label text-xs">{G.operatorLabel}</label>
                          <select
                            value={clause.operator}
                            onChange={(e) =>
                              patchClause(idx, cIdx, { operator: e.target.value as VisualOperator })
                            }
                            className="input !mt-0 !w-24 font-mono text-xs"
                          >
                            {VISUAL_OPERATORS.map((op) => (
                              <option key={op} value={op}>
                                {op}
                              </option>
                            ))}
                          </select>
                        </div>

                        <div className="space-y-1">
                          <div className="flex items-center justify-between gap-2">
                            <label className="label text-xs">{G.valueLabel}</label>
                            {clause.operator === 'in' ? (
                              <select aria-label={G.valueLabel} value={clause.listKind || 'string'}
                                onChange={e => patchClause(idx, cIdx, { listKind: e.target.value as 'string' | 'number' })}
                                className="rounded border border-border bg-[#fafafa] px-1.5 py-0.5 font-mono text-xs">
                                <option value="string">string[]</option>
                                <option value="number">number[]</option>
                              </select>
                            ) : (
                              <select
                                aria-label="Value type"
                                value={clause.valueKind}
                                onChange={(e) => {
                                  const vk = e.target.value as ValueKind;
                                  const nextVal =
                                    vk === 'boolean'
                                      ? clause.value === 'false'
                                        ? 'false'
                                        : 'true'
                                      : vk === 'number'
                                        ? /^-?\d+(\.\d+)?$/.test(clause.value.trim())
                                          ? clause.value
                                          : '0'
                                        : clause.value;
                                  patchClause(idx, cIdx, { valueKind: vk, value: nextVal });
                                }}
                                className="rounded border border-border bg-[#fafafa] px-1.5 py-0.5 font-mono text-[11px] text-slate-600"
                              >
                                <option value="string">string</option>
                                <option value="number">number</option>
                                <option value="boolean">bool</option>
                              </select>
                            )}
                          </div>
                          {clause.valueKind === 'boolean' && clause.operator !== 'in' ? (
                            <select
                              value={clause.value === 'false' ? 'false' : 'true'}
                              onChange={(e) => patchClause(idx, cIdx, { value: e.target.value })}
                              className="input !mt-0 font-mono text-xs"
                            >
                              <option value="true">true</option>
                              <option value="false">false</option>
                            </select>
                          ) : (
                            <input
                              type={clause.valueKind === 'number' && clause.operator !== 'in' ? 'number' : 'text'}
                              step="any"
                              value={clause.value}
                              onChange={(e) => patchClause(idx, cIdx, { value: e.target.value })}
                              placeholder={clause.operator === 'in' ? G.inListHint : ''}
                              className="input !mt-0 font-mono text-xs"
                            />
                          )}
                        </div>

                        <button
                          type="button"
                          disabled={rule.clauses.length <= 1}
                          onClick={() => patchRule(idx, { clauses: rule.clauses.filter((_, i) => i !== cIdx) })}
                          className="btn-quiet !min-h-[2.125rem] !px-2.5 text-xs text-slate-500 hover:text-[#dc2626]"
                        >
                          {G.removeClauseBtn}
                        </button>
                      </div>
                    );
                  })}

                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <button
                      type="button"
                      onClick={() =>
                        patchRule(idx, { clauses: [...rule.clauses, defaultClause(actionInfo, activePolicy)] })
                      }
                      className="btn-quiet !min-h-[1.875rem] text-xs"
                    >
                      <Plus size={13} aria-hidden="true" />
                      {G.addClauseBtn}
                    </button>
                    {hasNumericClause && <span className="text-xs text-slate-500">{G.rawUnitNote}</span>}
                  </div>
                </div>
              )}

              {rule.mode === 'require' && (
                <div className="space-y-2">
                  <p className="text-xs text-slate-600">{G.requireFactsHint}</p>
                  {factKeys.length === 0 ? (
                    <p className="text-xs text-slate-500">{G.requireFactsEmpty}</p>
                  ) : (
                    <div className="flex flex-wrap gap-2">
                      {factKeys.map((fact) => {
                        const checked = rule.require.includes(fact);
                        return (
                          <label
                            key={fact}
                            className={`inline-flex cursor-pointer items-center gap-1.5 rounded-[4px] border px-2.5 py-1 font-mono text-xs ${
                              checked
                                ? 'border-slate-900 bg-slate-900 text-white'
                                : 'border-border bg-white text-slate-700 hover:border-slate-400'
                            }`}
                          >
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() => toggleRequireFact(idx, fact)}
                              className="sr-only"
                            />
                            {fact}
                          </label>
                        );
                      })}
                    </div>
                  )}
                </div>
              )}

              {rule.mode === 'advanced' && (
                <div className="space-y-2">
                  <div className="flex items-start gap-2 rounded-[5px] border border-amber-300 bg-amber-50/80 px-3 py-2 text-xs text-amber-950">
                    <AlertTriangle size={14} className="mt-0.5 shrink-0 text-amber-700" aria-hidden="true" />
                    <span>{G.advancedWarning}</span>
                  </div>
                  <label className="label text-xs">{G.advancedRawLabel}</label>
                  <textarea
                    rows={Math.min(8, Math.max(2, rule.rawCondition.split('\n').length))}
                    value={rule.rawCondition}
                    onChange={(e) => patchRule(idx, { rawCondition: e.target.value })}
                    spellCheck={false}
                    className="input !mt-0 !bg-white font-mono text-xs leading-relaxed"
                  />
                </div>
              )}
            </div>

            {/* Notifications */}
            <div>
              <label className="label text-xs">{G.notifyLabel}</label>
              <input
                value={rule.notify.join(', ')}
                onChange={(e) =>
                  patchRule(idx, {
                    notify: e.target.value
                      .split(',')
                      .map((s) => s.trim())
                      .filter(Boolean),
                  })
                }
                placeholder={G.notifyPlaceholder}
                className="input font-mono text-xs"
              />
            </div>
          </section>
        );
      })}

      <button type="button" onClick={addRule} className="btn-quiet">
        <Plus size={14} aria-hidden="true" />
        {G.addRuleBtn}
      </button>
    </fieldset>
  );
}
