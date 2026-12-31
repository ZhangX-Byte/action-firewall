import type { ApprovalStep, Decision, ReplayReport, RuleSummary } from './types';

export type FieldNamespace = 'arguments' | 'facts' | 'counters' | 'usage' | 'identity';
export type VisualOperator = '==' | '!=' | '>' | '>=' | '<' | '<=' | 'in';
export type ConditionCombinator = 'AND' | 'OR';
export type ValueKind = 'string' | 'number' | 'boolean' | 'list';
export type RuleEditMode = 'visual' | 'require' | 'advanced';

export interface VisualClause {
  namespace: FieldNamespace;
  /** Key inside arguments/facts/counters/usage, or full path for identity (e.g. context.actor.id). */
  key: string;
  operator: VisualOperator;
  valueKind: ValueKind;
  // "100" and 100 are different CEL literals, even in a comma-separated input.
  listKind?: 'number' | 'string';
  /** Raw text input in form; interpreted according to valueKind (numbers kept exact, never unit-converted). */
  value: string;
}

export interface EditablePolicyRule {
  id: string;
  decision: Decision;
  reason_code: string;
  approval_route: string;
  approval_steps?: ApprovalStep[];
  disallow_self_approval: boolean;
  notify: string[];
  mode: RuleEditMode;
  combinator: ConditionCombinator;
  clauses: VisualClause[];
  require: string[];
  /** Preserved verbatim when mode === 'advanced' (never silently rewritten). */
  rawCondition: string;
}

export interface PolicyDraftDocument {
  toolName: string;
  toolVersion: string;
  rules: EditablePolicyRule[];
}

export const IDENTITY_FIELDS = [
  'context.actor.id',
  'context.subject.id',
  'context.agent.id',
  'context.tenant_id',
  'action.target.id',
  'action.target.type',
] as const;

export const VISUAL_OPERATORS: VisualOperator[] = ['==', '!=', '>', '>=', '<', '<=', 'in'];

const VALID_IDENT_KEY = /^[a-zA-Z0-9_.-]+$/;

function isWhitespace(ch: string): boolean {
  return ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r';
}

/**
 * Splits a CEL expression at top-level `&&` or `||` tokens (outside quotes and brackets).
 * Returns null if mixed combinators or unbalanced quotes/brackets/parens are encountered.
 */
function splitTopLevelLogical(expr: string): { combinator: ConditionCombinator; parts: string[] } | null {
  let depthParen = 0;
  let depthBracket = 0;
  let quote: '"' | "'" | null = null;
  let escaped = false;
  let combinator: ConditionCombinator | null = null;
  const parts: string[] = [];
  let start = 0;

  for (let i = 0; i < expr.length; i++) {
    const ch = expr[i];
    if (quote) {
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '(') {
      depthParen++;
      continue;
    }
    if (ch === ')') {
      depthParen--;
      if (depthParen < 0) return null;
      continue;
    }
    if (ch === '[') {
      depthBracket++;
      continue;
    }
    if (ch === ']') {
      depthBracket--;
      if (depthBracket < 0) return null;
      continue;
    }
    if (depthParen === 0 && depthBracket === 0) {
      const pair = expr.slice(i, i + 2);
      if (pair === '&&' || pair === '||') {
        const nextComb: ConditionCombinator = pair === '&&' ? 'AND' : 'OR';
        if (combinator && combinator !== nextComb) {
          // Mixed AND + OR cannot be represented cleanly as a flat single-group form.
          return null;
        }
        combinator = nextComb;
        parts.push(expr.slice(start, i).trim());
        i++;
        start = i + 1;
      }
    }
  }
  if (quote || depthParen !== 0 || depthBracket !== 0) return null;
  parts.push(expr.slice(start).trim());
  if (parts.some((p) => !p)) return null;
  return { combinator: combinator || 'AND', parts };
}

function parseQuotedString(raw: string): string | null {
  if (raw.length < 2) return null;
  const q = raw[0];
  if ((q !== '"' && q !== "'") || raw[raw.length - 1] !== q) return null;
  let out = '';
  for (let i = 1; i < raw.length - 1; i++) {
    const ch = raw[i];
    if (ch === '\\') {
      if (i + 1 >= raw.length - 1) return null;
      const next = raw[++i];
      if (next === 'n') out += '\n';
      else if (next === 't') out += '\t';
      else if (next === 'r') out += '\r';
      else if (next === '\\' || next === '"' || next === "'") out += next;
      else return null;
    } else if (ch === q) {
      return null;
    } else {
      out += ch;
    }
  }
  return out;
}

function parseFieldLHS(lhs: string): { namespace: FieldNamespace; key: string } | null {
  const s = lhs.trim();
  if ((IDENTITY_FIELDS as readonly string[]).includes(s)) {
    return { namespace: 'identity', key: s };
  }
  const mapPrefixes: Array<{ prefix: string; namespace: FieldNamespace }> = [
    { prefix: 'action.arguments[', namespace: 'arguments' },
    { prefix: 'facts[', namespace: 'facts' },
    { prefix: 'counters[', namespace: 'counters' },
    { prefix: 'usage[', namespace: 'usage' },
  ];
  for (const { prefix, namespace } of mapPrefixes) {
    if (s.startsWith(prefix) && s.endsWith(']')) {
      const inner = s.slice(prefix.length, -1).trim();
      const key = parseQuotedString(inner);
      if (key !== null && key.length > 0 && VALID_IDENT_KEY.test(key)) {
        return { namespace, key };
      }
      return null;
    }
  }
  return null;
}

function parseLiteralRHS(rhs: string): { valueKind: ValueKind; value: string } | null {
  const s = rhs.trim();
  if (!s) return null;
  if (s === 'true' || s === 'false') {
    return { valueKind: 'boolean', value: s };
  }
  if (/^-?\d+(\.\d+)?$/.test(s)) {
    return { valueKind: 'number', value: s };
  }
  const str = parseQuotedString(s);
  if (str !== null) {
    return { valueKind: 'string', value: str };
  }
  return null;
}

function parseListLiteralRHS(rhs: string): Pick<VisualClause, 'listKind' | 'value'> | null {
  const s = rhs.trim();
  if (!s.startsWith('[') || !s.endsWith(']')) return null;
  const inner = s.slice(1, -1).trim();
  if (!inner) return { listKind: 'string', value: '' };

  const items: string[] = [];
  let quote: '"' | "'" | null = null;
  let escaped = false;
  let start = 0;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (quote) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '[' || ch === ']' || ch === '(' || ch === ')') return null;
    if (ch === ',') {
      items.push(inner.slice(start, i).trim());
      start = i + 1;
    }
  }
  if (quote) return null;
  items.push(inner.slice(start).trim());
  if (items.some((x) => !x)) return null;

  const parsed: string[] = [];
  let elemKind: 'string' | 'number' | null = null;
  for (const item of items) {
    const lit = parseLiteralRHS(item);
    if (!lit || (lit.valueKind !== 'string' && lit.valueKind !== 'number')) return null;
    if (elemKind && elemKind !== lit.valueKind) return null;
    elemKind = lit.valueKind;
    // Keep ambiguous or whitespace-sensitive lists in the raw CEL editor.
    if (lit.valueKind === 'string' && (!lit.value || lit.value.trim() !== lit.value || /[,\r\n]/.test(lit.value))) return null;
    parsed.push(lit.value);
  }
  return { listKind: elemKind!, value: parsed.join(', ') };
}

function parseSingleClause(clause: string): VisualClause | null {
  const s = clause.trim();
  // Reject negation, parentheses, function calls, or arithmetic immediately.
  if (!s || s.startsWith('!') || s.startsWith('(')) return null;

  let depthBracket = 0;
  let quote: '"' | "'" | null = null;
  let escaped = false;
  let opIndex = -1;
  let foundOp: VisualOperator | null = null;

  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (quote) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '(' || ch === ')') return null;
    if (ch === '[') {
      depthBracket++;
      continue;
    }
    if (ch === ']') {
      depthBracket--;
      if (depthBracket < 0) return null;
      continue;
    }
    if (depthBracket !== 0) continue;

    const two = s.slice(i, i + 2);
    if (two === '==' || two === '!=' || two === '>=' || two === '<=') {
      if (foundOp) return null;
      foundOp = two;
      opIndex = i;
      i++;
      continue;
    }
    if (ch === '>' || ch === '<') {
      if (foundOp) return null;
      foundOp = ch;
      opIndex = i;
      continue;
    }
    if (
      s.slice(i, i + 2) === 'in' &&
      i > 0 &&
      isWhitespace(s[i - 1]) &&
      i + 2 < s.length &&
      isWhitespace(s[i + 2])
    ) {
      if (foundOp) return null;
      foundOp = 'in';
      opIndex = i;
      i++;
      continue;
    }
  }

  if (!foundOp || opIndex < 0) return null;
  const lhsRaw = s.slice(0, opIndex).trim();
  const rhsRaw = s.slice(opIndex + foundOp.length).trim();

  const field = parseFieldLHS(lhsRaw);
  if (!field) return null;

  if (foundOp === 'in') {
    const list = parseListLiteralRHS(rhsRaw);
    if (!list) return null;
    return {
      namespace: field.namespace,
      key: field.key,
      operator: 'in',
      valueKind: 'list',
      listKind: list.listKind,
      value: list.value,
    };
  }

  const lit = parseLiteralRHS(rhsRaw);
  if (!lit) return null;
  if ((foundOp === '>' || foundOp === '>=' || foundOp === '<' || foundOp === '<=') && lit.valueKind !== 'number') {
    return null;
  }
  return {
    namespace: field.namespace,
    key: field.key,
    operator: foundOp,
    valueKind: lit.valueKind,
    value: lit.value,
  };
}

/**
 * Losslessly parses a CEL condition string into structured visual form clauses.
 * Returns null for ANY expression that cannot be represented losslessly (e.g.
 * sql_op(), inspect.*, arithmetic, negation, field-to-field comparisons, mixed AND/OR).
 */
export function parseConditionToVisual(
  condition: string,
): { combinator: ConditionCombinator; clauses: VisualClause[] } | null {
  const trimmed = condition.trim();
  if (!trimmed) return null;
  const split = splitTopLevelLogical(trimmed);
  if (!split || split.parts.length === 0) return null;
  const clauses: VisualClause[] = [];
  for (const part of split.parts) {
    const parsed = parseSingleClause(part);
    if (!parsed) return null;
    clauses.push(parsed);
  }
  return { combinator: split.combinator, clauses };
}

export function formatFieldExpression(namespace: FieldNamespace, key: string): string {
  const trimmed = key.trim();
  if (namespace === 'identity') return trimmed || 'context.actor.id';
  if (namespace === 'arguments') return `action.arguments[${JSON.stringify(trimmed)}]`;
  if (namespace === 'facts') return `facts[${JSON.stringify(trimmed)}]`;
  if (namespace === 'counters') return `counters[${JSON.stringify(trimmed)}]`;
  return `usage[${JSON.stringify(trimmed)}]`;
}

export function serializeVisualClause(clause: VisualClause): string {
  const lhs = formatFieldExpression(clause.namespace, clause.key);
  if (clause.operator === 'in') {
    const rawItems = clause.value
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (clause.listKind === 'number' && rawItems.some(x => !/^-?\d+(\.\d*)?$/.test(x))) {
      throw new Error('Invalid numeric list');
    }
    const listExpr = rawItems.map((x) => clause.listKind === 'number' ? x : JSON.stringify(x)).join(', ');
    return `${lhs} in [${listExpr}]`;
  }
  if (clause.valueKind === 'boolean') {
    return `${lhs} ${clause.operator} ${clause.value === 'true' ? 'true' : 'false'}`;
  }
  if (clause.valueKind === 'number') {
    const num = clause.value.trim();
    return `${lhs} ${clause.operator} ${/^-?\d+(\.\d+)?$/.test(num) ? num : '0'}`;
  }
  return `${lhs} ${clause.operator} ${JSON.stringify(clause.value)}`;
}

export function serializeVisualClauses(combinator: ConditionCombinator, clauses: VisualClause[]): string {
  const joiner = combinator === 'OR' ? ' || ' : ' && ';
  return clauses.map(serializeVisualClause).join(joiner);
}

export function ruleSummaryToEditable(rule: RuleSummary): EditablePolicyRule {
  const base: Omit<EditablePolicyRule, 'mode' | 'combinator' | 'clauses' | 'require' | 'rawCondition'> = {
    id: rule.id,
    decision: rule.decision,
    reason_code: rule.reason_code,
    approval_route: rule.approval_route || '',
    approval_steps: rule.approval_steps?.map(s => ({ mode: s.mode, members: [...s.members] })),
    disallow_self_approval: !!rule.disallow_self_approval,
    notify: [...(rule.notify || [])],
  };

  if (rule.require && rule.require.length > 0) {
    return {
      ...base,
      mode: 'require',
      combinator: 'AND',
      clauses: [],
      require: [...rule.require],
      rawCondition: '',
    };
  }

  const rawCondition = (rule.condition || '').trim();
  const parsed = parseConditionToVisual(rawCondition);
  if (parsed) {
    return {
      ...base,
      mode: 'visual',
      combinator: parsed.combinator,
      clauses: parsed.clauses,
      require: [],
      rawCondition,
    };
  }

  return {
    ...base,
    mode: 'advanced',
    combinator: 'AND',
    clauses: [],
    require: [],
    rawCondition,
  };
}

function yamlScalar(s: string): string {
  if (/^[a-zA-Z0-9_./-]+$/.test(s) && !/^(true|false|null|yes|no|on|off|\d+)$/i.test(s)) {
    return s;
  }
  return JSON.stringify(s);
}

function yamlConditionValue(expr: string): string {
  const clean = expr.trim();
  if (!clean.includes('\n')) {
    return JSON.stringify(clean);
  }
  const indented = clean
    .split('\n')
    .map((line) => `      ${line}`)
    .join('\n');
  return `|\n${indented}`;
}

/**
 * Serializes EditablePolicyRule[] into strict Go-compatible policy.yaml
 * matching `internal/policy/model.go` (`dec.KnownFields(true)`).
 * Preserves advanced raw CEL expressions verbatim without rewriting them.
 */
export function serializePolicyYAML(doc: PolicyDraftDocument): string {
  const lines: string[] = [
    'tool:',
    `  name: ${yamlScalar(doc.toolName)}`,
    `  version: ${JSON.stringify(doc.toolVersion || '1')}`,
    'policies:',
  ];

  for (const r of doc.rules) {
    lines.push(`  - id: ${yamlScalar(r.id.trim())}`);
    if (r.mode === 'require') {
      const req = r.require.map((x) => x.trim()).filter(Boolean);
      lines.push(`    require: [${req.map(yamlScalar).join(', ')}]`);
    } else if (r.mode === 'visual' && r.clauses.length > 0) {
      const expr = serializeVisualClauses(r.combinator, r.clauses);
      lines.push(`    condition: ${yamlConditionValue(expr)}`);
    } else {
      lines.push(`    condition: ${yamlConditionValue(r.rawCondition)}`);
    }
    lines.push(`    decision: ${r.decision}`);
    lines.push(`    reason_code: ${yamlScalar(r.reason_code.trim())}`);
    if (r.decision === 'approve') {
      if (r.approval_steps) {
        lines.push(`    approval_steps: ${JSON.stringify(r.approval_steps)}`);
      } else if (r.approval_route.trim()) {
        lines.push(`    approval_route: ${yamlScalar(r.approval_route.trim())}`);
      }
      lines.push(`    disallow_self_approval: ${r.disallow_self_approval}`);
    }
    const notify = r.notify.map((n) => n.trim()).filter(Boolean);
    if (notify.length > 0) {
      lines.push(`    notify: [${notify.map(yamlScalar).join(', ')}]`);
    }
  }

  return lines.join('\n') + '\n';
}

export function slugifyPolicyRuleId(name: string, index = 1): string {
  const base = name
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
  return base || `rule-${index}`;
}

/**
 * Produces a concise, human-readable summary of a rule's trigger condition
 * without fabricating currency units or hiding advanced CEL complexity.
 */
export function summarizeRuleTrigger(
  rule: Pick<RuleSummary, 'condition' | 'require'>,
  labels: { summaryRequire: string; summaryAdvanced: string; summaryAnd: string; summaryOr: string },
): { text: string; isAdvanced: boolean; usesNumeric: boolean } {
  if (rule.require && rule.require.length > 0) {
    return {
      text: labels.summaryRequire.replace('{facts}', rule.require.join(', ')),
      isAdvanced: false,
      usesNumeric: false,
    };
  }
  const raw = (rule.condition || '').trim();
  const parsed = parseConditionToVisual(raw);
  if (!parsed) {
    return {
      text: labels.summaryAdvanced.replace('{expr}', raw || '—'),
      isAdvanced: true,
      usesNumeric: false,
    };
  }
  const usesNumeric = parsed.clauses.some((c) => c.valueKind === 'number');
  const pieces = parsed.clauses.map((c) => {
    const fieldText = c.namespace === 'identity' ? c.key : `${c.namespace}.${c.key}`;
    if (c.operator === 'in') {
      return `${fieldText} in [${c.value}]`;
    }
    return `${fieldText} ${c.operator} ${c.value}`;
  });
  return {
    text: pieces.join(parsed.combinator === 'OR' ? labels.summaryOr : labels.summaryAnd),
    isAdvanced: false,
    usesNumeric,
  };
}

export interface ReplaySummaryBreakdown {
  total: number;
  changed: number;
  decisionChanges: number;
  approvalChanges: number;
  notifyChanges: number;
  invalidCount: number;
}

function routesFingerprint(routes?: string[], selfDisallowed?: Record<string, boolean>): string {
  const sorted = [...(routes || [])].sort();
  const selfKeys = Object.entries(selfDisallowed || {})
    .filter(([, v]) => v)
    .map(([k]) => k)
    .sort();
  return `${sorted.join(',')}|${selfKeys.join(',')}`;
}

function notifyFingerprint(channels?: string[]): string {
  return [...(channels || [])].sort().join(',');
}

/** Computes real, non-fabricated breakdown metrics strictly from ReplayReport.results. */
export function summarizeReplayReport(report: ReplayReport): ReplaySummaryBreakdown {
  let decisionChanges = 0;
  let approvalChanges = 0;
  let notifyChanges = 0;
  let invalidCount = 0;

  for (const entry of report.results || []) {
    const b = entry.baseline;
    const c = entry.candidate;
    if (
      b.reason_code === 'INVALID_ACTION' ||
      b.reason_code === 'EVALUATION_ERROR' ||
      c?.reason_code === 'INVALID_ACTION' ||
      c?.reason_code === 'EVALUATION_ERROR'
    ) {
      invalidCount++;
    }
    if (!c) continue;
    if (b.decision !== c.decision) decisionChanges++;
    if (routesFingerprint(b.approval_routes, b.self_approval_disallowed) !== routesFingerprint(c.approval_routes, c.self_approval_disallowed)) {
      approvalChanges++;
    }
    if (notifyFingerprint(b.notify_channels) !== notifyFingerprint(c.notify_channels)) {
      notifyChanges++;
    }
  }

  return {
    total: report.total,
    changed: report.changed,
    decisionChanges,
    approvalChanges,
    notifyChanges,
    invalidCount,
  };
}
