import { Bell, ChevronRight, ExternalLink } from 'lucide-react';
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
  feishu: 'border-l-accent-600',
  slack: 'border-l-[#16a34a]',
  wecom: 'border-l-accent-600',
  dingtalk: 'border-l-slate-900',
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
    <details className="group mt-3 rounded-[5px] border border-border bg-white text-sm">
      <summary className="flex cursor-pointer list-none flex-wrap items-center gap-2 rounded-[5px] px-3.5 py-2.5 text-[13px] hover:bg-[#fafafa] [&::-webkit-details-marker]:hidden">
          <ChevronRight className="h-4 w-4 shrink-0 text-slate-400 group-open:rotate-90" aria-hidden="true" />
          <Bell className="h-4 w-4 shrink-0 text-slate-500" aria-hidden="true" />
          <span className="font-medium text-slate-900">{np.title}</span>
          {groups.map((g) => (
            <span key={g.channel_id} className="text-slate-500">
              #{g.channel_id}
            </span>
          ))}
      </summary>
      <div className="border-t border-border px-4 pb-4 pt-3">
        <p className="text-slate-500">
          {np.noticePrefix} <code className="font-mono text-xs">ACTION_FIREWALL_NOTIFY_CHANNELS</code> {np.noticeSuffix}
        </p>

      <div className="mt-3 flex flex-wrap gap-1.5">
        {first.previews.map((p) => (
          <button
            key={p.platform}
            type="button"
            onClick={() => setPlatform(p.platform)}
            className={`shrink-0 whitespace-nowrap rounded-[4px] border px-2.5 py-1 font-mono text-xs font-medium transition-colors ${
              active.platform === p.platform
                ? 'border-slate-900 bg-slate-900 text-white'
                : 'border-border bg-white text-slate-600 hover:border-slate-400 hover:text-slate-900'
            }`}
          >
            {PLATFORM_LABELS[p.platform] || p.platform}
          </button>
        ))}
      </div>

      <div className={`mt-3 rounded-[5px] border border-border border-l-2 ${PLATFORM_ACCENT[active.platform] || 'border-l-slate-700'} bg-[#fafafa] p-3.5`}>
        <div className="flex items-start justify-between gap-2">
          <div className="min-w-0 font-semibold text-slate-900 leading-snug">{active.title}</div>
          <span className="shrink-0 whitespace-nowrap text-slate-500">
            {PLATFORM_LABELS[active.platform]}
          </span>
        </div>

        <dl className="mt-2.5 divide-y divide-slate-100 border-t border-slate-100 text-sm">
          {kvFields.map((field, i) => (
            <div key={`${field.label}-${i}`} className="grid grid-cols-[7rem_minmax(0,1fr)] gap-3 py-2">
              <dt className="text-slate-500">{np.fields[field.label] || field.label}</dt>
              <dd className="break-words text-slate-900">{field.value}</dd>
            </div>
          ))}
        </dl>

        {hasConsoleLink && (
          <div className="mt-2 pt-1">
            <span className="inline-flex items-center gap-1 whitespace-nowrap rounded-[5px] bg-slate-900 px-3 py-1.5 text-xs font-medium text-white">
              {np.openConsole} <ExternalLink className="h-3.5 w-3.5 shrink-0" />
            </span>
          </div>
        )}

        <details className="mt-2.5 border-t border-slate-100 pt-2">
          <summary className="cursor-pointer text-sm text-slate-500 hover:text-slate-800">
            {np.inspectPrefix} {PLATFORM_LABELS[active.platform]} {np.inspectSuffix}
          </summary>
          <pre className="mt-2 max-h-48 overflow-auto rounded-[5px] border border-border bg-[#f4f4f5] p-3 font-mono text-xs leading-relaxed text-slate-800">
            {JSON.stringify(active.payload, null, 2)}
          </pre>
        </details>
      </div>
      </div>
    </details>
  );
}
