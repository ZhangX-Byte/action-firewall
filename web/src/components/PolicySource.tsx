import { AlertTriangle, FileText, Info, Rocket } from 'lucide-react';
import { fill, useI18n } from '../i18n';
import type { ActivePolicy } from '../types';
import { CopyHash } from './ui';

// Where the rules in use come from. Everybody who sees the policy sees this.
export function PolicySource({ policy, admin, collapsed = false }: { policy: ActivePolicy; admin: boolean; collapsed?: boolean }) {
  const { t } = useI18n();
  const R = t.releases;
  if (!policy.source) return null; // a server before v0.6
  const published = policy.source === 'console';
  const Icon = published ? Rocket : FileText;
  const content = (
    <div className="space-y-2 text-sm">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
        <h2 className="card-title">{R.sourceTitle}</h2>
        <span className="inline-flex min-w-0 items-center gap-1.5 text-slate-800">
          <Icon className="h-4 w-4 shrink-0 text-slate-500" aria-hidden="true" />
          <span className="min-w-0 [overflow-wrap:anywhere]">{published ? fill(R.fromConsole, { id: policy.release_id || '' }) : R.fromFile}</span>
        </span>
        {!policy.unavailable && <CopyHash value={policy.policy_version} />}
        {!!policy.seq && <span className="text-slate-500">{fill(R.activation, { n: policy.seq })}</span>}
      </div>
      {policy.unavailable && (
        <div role="alert" className="flex items-start gap-2 rounded-[5px] border border-border border-l-2 border-l-[#dc2626] bg-[#fafafa] px-3 py-2 leading-relaxed text-slate-900">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#dc2626]" aria-hidden="true" />
          <div className="min-w-0 [overflow-wrap:anywhere]">
            <p>{R.unavailable}</p>
            {admin && <p className="mt-1">{fill(R.unavailableAdmin, { tool: policy.tool })}</p>}
          </div>
        </div>
      )}
      {policy.file_ignored && (
        <p className="flex items-start gap-2 leading-relaxed text-slate-700">
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-slate-500" aria-hidden="true" />{R.fileIgnored}
        </p>
      )}
    </div>
  );
  if (collapsed) {
    return (
      <details aria-label={R.sourceTitle} className="card group overflow-hidden text-sm">
        <summary className="cursor-pointer list-none px-4 py-2.5 font-medium text-slate-700 marker:hidden [&::-webkit-details-marker]:hidden">
          <span className="inline-flex items-center gap-2">
            <span className="text-xs text-slate-400 transition group-open:rotate-90">▶</span>
            {R.sourceTitle}
          </span>
        </summary>
        <div className="border-t border-border px-4 py-2.5">{content}</div>
      </details>
    );
  }
  return <section aria-label={R.sourceTitle} className="card px-4 py-2.5">{content}</section>;
}
