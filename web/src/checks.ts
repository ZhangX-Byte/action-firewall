import type { Messages } from './i18n';
import type { Inspection, LimitUse } from './types';

// The server counts with 64 bits, so a very large number may arrive rounded.
export function amount(n: number): string {
  return (Number.isSafeInteger(n) ? '' : '≈ ') + n.toLocaleString('en-US');
}

export function together(use: LimitUse): string {
  return amount(use.before + use.amount);
}

export interface Finding {
  key: keyof Messages['checks']['findings'];
  tone: 'good' | 'warn' | 'info';
}

const HAS_ROWS = ['SELECT', 'UPDATE', 'DELETE'];

// What a reviewer has to know about a statement, the most important first.
export function findings(r: Inspection): Finding[] {
  const out: Finding[] = [];
  if (HAS_ROWS.includes(r.statement)) {
    if (r.bound_columns?.length) out.push({ key: 'rowsNamed', tone: 'good' });
    else if (!r.has_where) out.push({ key: 'noWhere', tone: 'warn' });
    else if (r.where_is_constant) out.push({ key: 'whereConstant', tone: 'warn' });
    else out.push({ key: 'rowsOpen', tone: 'warn' });
  }
  if (r.has_limit) out.push({ key: 'limited', tone: 'info' });
  if (r.has_subquery) out.push({ key: 'otherQuery', tone: 'info' });
  if (r.locks_rows) out.push({ key: 'locksRows', tone: 'info' });
  return out;
}
