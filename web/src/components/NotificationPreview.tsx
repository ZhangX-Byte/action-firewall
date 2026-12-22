import { Bell, ExternalLink } from 'lucide-react';
import { useState } from 'react';
import { useI18n } from '../i18n';
import type { StepNotificationGroup } from '../types';

const PLATFORM_LABELS: Record<string, string> = {
  feishu: 'Feishu',
  slack: 'Slack',
  wecom: 'WeCom',
  dingtalk: 'DingTalk',
  generic: 'Generic',
};

const PLATFORM_ACCENT: Record<string, string> = {
  feishu: 'border-l-blue-500',
  slack: 'border-l-emerald-600',
  wecom: 'border-l-sky-600',
  dingtalk: 'border-l-indigo-600',
  generic: 'border-l-slate-700',
};

interface ParsedField {
  label: string;
  value: string;
  isConsoleLink?: boolean;
}

function parseMarkdownFields(markdown: string): ParsedField[] {
  const fields: ParsedField[] = [];
  for (const rawLine of markdown.split('\n')) {
    const line = rawLine.trim();
    if (!line || line.startsWith('### ')) continue;
    const cleaned = line.replace(/^- /, '');
    if (cleaned.includes('Open in Action Firewall')) {
      fields.push({ label: 'Console', value: 'Open in Action Firewall Console', isConsoleLink: true });
      continue;
    }
    const match = cleaned.match(/^\*\*(.+?)\*\*:\s*(.*)$/);
    if (match) {
      fields.push({
        label: match[1].trim(),
        value: match[2].replaceAll('`', '').trim(),
      });
    } else {
      fields.push({ label: 'Info', value: cleaned.replaceAll('`', '').trim() });
    }
  }
  return fields;
}

export function NotificationPreviewCard({ groups }: { groups: StepNotificationGroup[] }) {
  const { t } = useI18n();
  const [platform, setPlatform] = useState<'feishu' | 'slack' | 'wecom' | 'dingtalk' | 'generic'>('feishu');
  if (!groups || groups.length === 0) return null;

  const first = groups[0];
  const active = first.previews.find((p) => p.platform === platform) || first.previews[0];
  if (!active) return null;

  const fields = parseMarkdownFields(active.markdown);
  const kvFields = fields.filter((f) => !f.isConsoleLink);
  const hasConsoleLink = fields.some((f) => f.isConsoleLink);
  const np = t.playground.notifyPreview;

  return (
    <div className="mt-3 rounded-lg border border-sky-200 bg-sky-50/40 p-3 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5 font-semibold text-slate-800">
          <Bell className="h-3.5 w-3.5 text-sky-700 shrink-0" />
          <span>{np.title}</span>
          {groups.map((g) => (
            <span key={g.channel_id} className="rounded bg-white px-1.5 py-0.5 font-mono text-[10px] text-sky-800 ring-1 ring-sky-200">
              #{g.channel_id}
            </span>
          ))}
        </div>
        <span className="text-[10px] text-slate-500">
          {np.noticePrefix} <code className="font-mono">ACTION_FIREWALL_NOTIFY_CHANNELS</code> {np.noticeSuffix}
        </span>
      </div>

      <div className="mt-2 flex flex-wrap gap-1">
        {first.previews.map((p) => (
          <button
            key={p.platform}
            type="button"
            onClick={() => setPlatform(p.platform)}
            className={`whitespace-nowrap shrink-0 rounded px-2 py-1 text-[11px] font-medium transition-colors ${
              active.platform === p.platform
                ? 'bg-slate-900 text-white'
                : 'bg-white text-slate-600 ring-1 ring-slate-200 hover:bg-slate-50'
            }`}
          >
            {PLATFORM_LABELS[p.platform] || p.platform}
          </button>
        ))}
      </div>

      <div className={`mt-2 rounded-md border border-slate-200 border-l-4 ${PLATFORM_ACCENT[active.platform] || 'border-l-slate-600'} bg-white p-3 shadow-xs`}>
        <div className="flex items-start justify-between gap-2">
          <div className="min-w-0 font-semibold text-slate-900 leading-snug">{active.title}</div>
          <span className="whitespace-nowrap shrink-0 rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-600">
            {PLATFORM_LABELS[active.platform]}
          </span>
        </div>

        <dl className="mt-2.5 divide-y divide-slate-100 border-t border-slate-100 text-[11px]">
          {kvFields.map((field, i) => (
            <div key={`${field.label}-${i}`} className="grid grid-cols-[minmax(88px,auto)_minmax(0,1fr)] gap-2 py-1.5">
              <dt className="font-medium text-slate-500 whitespace-nowrap">{np.fields[field.label] || field.label}</dt>
              <dd className="font-mono text-slate-800 break-words">{field.value}</dd>
            </div>
          ))}
        </dl>

        {hasConsoleLink && (
          <div className="mt-2 pt-1">
            <span className="inline-flex items-center gap-1 whitespace-nowrap rounded bg-slate-900 px-2.5 py-1 text-[10px] font-medium text-white">
              {np.openConsole} <ExternalLink className="h-2.5 w-2.5 shrink-0" />
            </span>
          </div>
        )}

        <details className="mt-2.5 border-t border-slate-100 pt-2">
          <summary className="cursor-pointer text-[11px] font-medium text-slate-500 hover:text-slate-800">
            {np.inspectPrefix} {PLATFORM_LABELS[active.platform]} {np.inspectSuffix}
          </summary>
          <pre className="mt-2 max-h-48 overflow-auto rounded bg-slate-950 p-2.5 font-mono text-[10px] leading-relaxed text-emerald-200">
            {JSON.stringify(active.payload, null, 2)}
          </pre>
        </details>
      </div>
    </div>
  );
}
