import type { LocalReminderRule } from './local/api';

export type HandoffItem = {
  kind: 'record' | 'watch' | 'approve' | 'allow' | 'deny' | 'quarantine';
  condition: 'none' | 'tool' | 'path' | 'outcome' | 'remap';
  notify?: boolean;
};
const format = 'action-firewall/handoff-v1';

export function portableReminder(rule: LocalReminderRule): HandoffItem {
  const hints = [rule.path_pattern && 'path', rule.outcomes?.length && 'outcome', rule.tools?.length && 'tool'].filter(Boolean);
  return {kind:'watch', condition: hints.length === 1 ? hints[0] as HandoffItem['condition'] : 'remap', ...(rule.desktop_notify ? {notify:true} : {})};
}

export function parseHandoff(raw: string): HandoffItem[] {
  if (raw.length > 16384) throw new Error();
  const h = JSON.parse(raw);
  // The closed vocabulary contains neither whitespace nor escape sequences.
  // A reserialization check also rejects duplicate keys (JSON.parse uses last).
  if (raw.replace(/[ \r\n\t]/g,'') !== JSON.stringify(h) || h?.format !== format || Object.keys(h).length !== 2 ||
    !Array.isArray(h.items) || !h.items.length || h.items.length > 129) throw new Error();
  return h.items.map((item: HandoffItem) => {
    if (!item || Object.keys(item).some(k => !['kind','condition','notify'].includes(k)) ||
      !['record','watch','approve','allow','deny','quarantine'].includes(item.kind) ||
      (item.kind === 'record' ? item.condition !== 'none' : !['tool','path','outcome','remap'].includes(item.condition)) ||
      ('notify' in item && (item.kind !== 'watch' || typeof item.notify !== 'boolean'))) throw new Error();
    return { kind:item.kind, condition:item.condition, ...(item.notify ? {notify:true} : {}) };
  });
}

export function handoffFile(items: HandoffItem[]) {
  const clean = parseHandoff(JSON.stringify({format,items}));
  return JSON.stringify({format, items:clean}, null, 2) + '\n';
}
