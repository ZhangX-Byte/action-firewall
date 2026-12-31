import type { ActionInfo, IntentSummary } from './types';

export interface RecordField {
  source: 'arguments' | 'facts';
  name: string;
  kind: 'integer' | 'boolean' | 'string';
  currency?: string;
  needsCurrency?: boolean;
  choices?: string[];
}

// Keep field metadata, never seed a reusable rule with a customer's values.
export function recordFields(action: ActionInfo, it?: IntentSummary): RecordField[] {
  const out: RecordField[] = [];
  if ((it && action.tool !== it.tool_name) || !action.loaded) return out;
  for (const source of ['arguments', 'facts'] as const) {
    const values = source === 'arguments' ? it?.action?.arguments : it?.fact_snapshot;
    const types = source === 'arguments' ? action.arguments.properties : action.connection?.fact_types;
    for (const name of Object.keys((it ? values : types) || {})) {
      const v = values?.[name];
      const spec = action.arguments.properties?.[name];
      if (source === 'facts' ? !action.facts?.includes(name) : !spec) continue;
      if (/(^|_)(id|password|passwd|token|secret|api_key|credential|signature|authorization|name|email|phone|sql|command|date|timestamp|time|at|summary|nonce|address|recipient|note|notes|remark|remarks|comment|memo|(order|invoice|ticket|account|customer|user)_?(no|number|id|name))($|_)/i.test(name)) continue;
      const kind = !it ? (source === 'arguments' ? spec?.type : action.connection?.fact_types[name]) :
        Number.isSafeInteger(v) ? 'integer' : typeof v === 'boolean' ? 'boolean'
        : typeof v === 'string' && v.trim() && !/redacted|^\*+$/i.test(v) ? 'string' : null;
      if ((kind !== 'integer' && kind !== 'boolean' && kind !== 'string') || (source === 'arguments' && spec?.type !== kind)) continue;
      if (kind === 'string' && (source !== 'arguments' || !spec?.enum?.length || it && !spec.enum.includes(v as string))) continue;
      // Keep in sync with recordChange.condition; ambiguous integer units in
      // a currency-bearing schema are never silently treated as unitless.
      const declaredCurrency = source === 'arguments' ? action.arguments.properties?.currency?.type === 'string' : action.facts?.includes('currency');
      const money = kind === 'integer' && !/^(minor_version|retry_balance)$/i.test(name) &&
        (declaredCurrency || /(^|_)(amount|price|balance|minor|cents|refund|payout|total|subtotal|fee|credit|cost|tax|discount|revenue|debit|charge)(_|$)/i.test(name));
      const currency = money && typeof values?.currency === 'string' && /^[A-Z]{3}$/.test(values.currency) ? values.currency : undefined;
      if (money && (!declaredCurrency || (it ? !currency : source === 'facts' && action.connection?.fact_types.currency !== 'currency'))) continue;
      if (money && !it) {
        out.push({ source, name, kind, needsCurrency:true });
        continue;
      }
      out.push({ source, name, kind, currency, choices: source === 'arguments' ? spec?.enum : undefined });
    }
  }
  return out;
}

// Never round an amount to fit the selected storage unit.
export function storedUnits(raw: string, decimals: number): string | undefined {
  if (![0, 1, 2, 3].includes(decimals) || !/^-?\d{1,19}(?:\.\d{1,3})?$/.test(raw)) return;
  const [whole, fraction = ''] = raw.split('.');
  if (fraction.length > decimals) return;
  const n = BigInt(whole + fraction.padEnd(decimals, '0'));
  if (BigInt.asIntN(64, n) === n) return n.toString();
}
