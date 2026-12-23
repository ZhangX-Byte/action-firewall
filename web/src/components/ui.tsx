import { AlertTriangle, Ban, Check, CheckCircle2, ChevronRight, CircleHelp, Clock, Copy, Hourglass, PauseCircle, XCircle, type LucideIcon } from 'lucide-react';
import { useState } from 'react';
import { useI18n } from '../i18n';
import { useWords } from '../i18n/words';

// How the console is built:
// - Classes card, btn-*, input, label, page-title and table-head are in index.css.
// - No text below text-xs. font-mono only for what one copies or compares: IDs, hashes, code.
// - Codes of the server go through useWords(); the code itself stays in the tooltip
//   or under "Technical details".
// - Accent for what one can press, status colors only for how an action stands.

const GOOD = 'bg-emerald-50 text-emerald-800 ring-emerald-200';
const BAD = 'bg-rose-50 text-rose-800 ring-rose-200';
const WAITS = 'bg-amber-50 text-amber-900 ring-amber-300';
const MOVES = 'bg-accent-50 text-accent-800 ring-accent-200';
const HELD = 'bg-purple-50 text-purple-800 ring-purple-200';
const OPEN = 'bg-orange-50 text-orange-900 ring-orange-300';
const PLAIN = 'bg-slate-100 text-slate-700 ring-slate-200';

const STATES: Record<string, [string, LucideIcon]> = {
  ALLOW: [GOOD, CheckCircle2], SUCCEEDED: [GOOD, CheckCircle2],
  DENY: [BAD, Ban], REJECTED: [BAD, Ban], FAILED: [BAD, XCircle],
  PENDING_APPROVAL: [WAITS, Hourglass], APPROVE: [WAITS, Hourglass],
  APPROVED: [MOVES, Clock], RECHECKING: [MOVES, Clock], EXECUTING: [MOVES, Clock],
  QUARANTINED: [HELD, PauseCircle], QUARANTINE: [HELD, PauseCircle],
  UNKNOWN: [OPEN, CircleHelp], EXPIRED: [PLAIN, Clock], NOT_SENT: [PLAIN, Ban],
};

export function StatusBadge({ value }: { value?: string }) {
  const { state } = useWords();
  const { t } = useI18n();
  if (!value) return <span className="text-slate-400">—</span>;
  const [cls, Icon] = STATES[value.toUpperCase()] || [PLAIN, undefined];
  return (
    <span title={value} className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-md px-2 py-0.5 text-xs font-medium ring-1 ring-inset ${cls}`}>
      {Icon && <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />}
      {(t.execution.events as Record<string, string>)[value] || state(value)}
    </span>
  );
}

export function CopyHash({ value, length = 12 }: { value?: string; length?: number }) {
  const [copied, setCopied] = useState(false);
  if (!value) return <span className="text-slate-400">—</span>;
  const short = value.length > length ? `${value.slice(0, length)}…` : value;
  const onCopy = async (e: React.MouseEvent) => {
    e.stopPropagation();
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1200);
    } catch {
      // ignore clipboard errors
    }
  };
  return (
    <button
      type="button"
      onClick={onCopy}
      title={value}
      className="inline-flex items-center gap-1.5 rounded px-1 py-0.5 font-mono text-xs text-slate-600 transition-colors hover:bg-slate-100 hover:text-slate-900"
    >
      <span>{short}</span>
      {copied ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5 text-slate-400" />}
    </button>
  );
}

// Names and values in two columns that a person can read. JSON is under "Technical details".
export function Values({ data }: { data?: Record<string, unknown> }) {
  const { field, value } = useWords();
  const rows = Object.entries(data || {});
  if (rows.length === 0) return <p className="text-slate-500">—</p>;
  return (
    <dl className="divide-y divide-slate-100">
      {rows.map(([name, v]) => {
        const code = typeof v === 'object' || name === 'sql';
        return (
          <div key={name} className={code ? 'py-2' : 'flex items-baseline justify-between gap-6 py-2'}>
            <dt className="shrink-0 text-slate-600" title={name}>{field(name)}</dt>
            <dd className={code
              ? 'mt-1.5 overflow-x-auto whitespace-pre-wrap rounded-lg bg-slate-100 px-3 py-2.5 font-mono text-sm text-slate-900'
              : 'min-w-0 text-right font-medium text-slate-900 [overflow-wrap:anywhere]'}>{value(name, v, data)}</dd>
          </div>
        );
      })}
    </dl>
  );
}

export function PageHead({ title, hint, children }: { title: React.ReactNode; hint?: React.ReactNode; children?: React.ReactNode }) {
  return (
    <header className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3">
      <div className="min-w-0">
        <h1 className="page-title">{title}</h1>
        {hint && <p className="page-hint">{hint}</p>}
      </div>
      {children && <div className="flex flex-wrap items-center gap-2">{children}</div>}
    </header>
  );
}

const NOTE = {
  info: 'border-accent-200 bg-accent-50 text-accent-950',
  ok: 'border-emerald-200 bg-emerald-50 text-emerald-900',
  warn: 'border-amber-300 bg-amber-50 text-amber-950',
  err: 'border-rose-200 bg-rose-50 text-rose-800',
};

export function Note({ kind = 'info', children, className = '' }: { kind?: keyof typeof NOTE; children: React.ReactNode; className?: string }) {
  return (
    <div role={kind === 'err' ? 'alert' : 'status'} className={`flex items-start gap-2.5 rounded-lg border px-4 py-3 text-sm ${NOTE[kind]} ${className}`}>
      {(kind === 'warn' || kind === 'err') && <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />}
      <div className="min-w-0 flex-1 [overflow-wrap:anywhere]">{children}</div>
    </div>
  );
}

export function Section({ title, meta, open, onToggle, children }: { title: string; meta?: React.ReactNode; open?: boolean; onToggle?: (open: boolean) => void; children: React.ReactNode }) {
  return (
    <details open={open} onToggle={onToggle && ((e) => onToggle(e.currentTarget.open))} className="group rounded-lg border border-border bg-white">
      <summary className="flex cursor-pointer list-none flex-wrap items-center gap-2 rounded-lg px-4 py-3 text-sm hover:bg-slate-50 [&::-webkit-details-marker]:hidden">
        <ChevronRight className="h-4 w-4 shrink-0 text-slate-400 transition-transform group-open:rotate-90" aria-hidden="true" />
        <span className="font-medium text-slate-900">{title}</span>
        {meta}
      </summary>
      <div className="px-4 pb-4">{children}</div>
    </details>
  );
}

export function formatTime(iso?: string): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}
