import type { WatchRuleSummary } from './types';

export interface WatchDraftDocument {
  toolName: string;
  toolVersion: string;
  rules: WatchRuleSummary[];
}

export function slugifyWatchId(name: string, index = 1): string {
  const base = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
  return base || `watch-rule-${index}`;
}

// Only the gateway parses watches.yaml. Both the initial view and /validate
// return the same compiled rule shape, including inherited platform rules.
export function editableWatches(rules: WatchRuleSummary[]): WatchRuleSummary[] {
  return rules.filter((r) => !r.mandatory);
}

function yamlQuoteString(s: string): string {
  if (/^[a-zA-Z0-9_./-]+$/.test(s) && !/^(true|false|null|yes|no|on|off|\d+)$/i.test(s)) {
    return s;
  }
  return JSON.stringify(s);
}

// serializeWatchesYAML produces canonical, human-readable watches.yaml while
// preserving CEL conditions verbatim and enforcing info-severity zero-notify rules.
export function serializeWatchesYAML(doc: WatchDraftDocument): string {
  const lines: string[] = [
    'apiVersion: actionfirewall/v1',
    'kind: WatchSet',
    'tool:',
    `  name: ${yamlQuoteString(doc.toolName)}`,
    `  version: ${JSON.stringify(doc.toolVersion || '1')}`,
  ];

  const tenantRules = editableWatches(doc.rules);
  if (tenantRules.length === 0) {
    lines.push('watches: []');
    return lines.join('\n') + '\n';
  }

  lines.push('watches:');
  for (const r of tenantRules) {
    lines.push(`  - id: ${yamlQuoteString(r.id.trim())}`);
    lines.push(`    name: ${JSON.stringify(r.name.trim())}`);
    lines.push(`    severity: ${r.severity}`);

    const fields = (r.fields || []).map((f) => f.trim()).filter(Boolean);
    const keywords = (r.keywords || []).map((k) => k.trim()).filter(Boolean);
    if (fields.length > 0) {
      lines.push('    fields:');
      for (const f of fields) {
        lines.push(`      - ${yamlQuoteString(f)}`);
      }
      lines.push(`    match_mode: ${r.match_mode || 'contains'}`);
      lines.push(`    keyword_operator: ${r.keyword_operator || 'any'}`);
    }
    if (keywords.length > 0) {
      lines.push('    keywords:');
      for (const kw of keywords) {
        lines.push(`      - ${JSON.stringify(kw)}`);
      }
    }

    const cond = (r.condition || '').trim();
    if (cond) {
      lines.push(`    condition: ${JSON.stringify(cond)}`);
    }

    const notify = r.severity === 'info' ? [] : (r.notify || []).filter((n) => n.channel.trim());
    if (notify.length > 0) {
      lines.push('    notify:');
      for (const target of notify) {
        lines.push(`      - channel: ${yamlQuoteString(target.channel.trim())}`);
        lines.push(`        include_summary: ${target.include_summary ? 'true' : 'false'}`);
      }
    }
  }
  return lines.join('\n') + '\n';
}
