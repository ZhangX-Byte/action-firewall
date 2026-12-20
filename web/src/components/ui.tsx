import { Check, Copy } from 'lucide-react';
import { useState } from 'react';

const STATE_STYLES: Record<string, string> = {
  ALLOW: 'bg-emerald-50 text-emerald-700 ring-emerald-200',
  allow: 'bg-emerald-50 text-emerald-700 ring-emerald-200',
  SUCCEEDED: 'bg-emerald-100 text-emerald-800 ring-emerald-300',
  DENY: 'bg-rose-50 text-rose-700 ring-rose-200',
  deny: 'bg-rose-50 text-rose-700 ring-rose-200',
  REJECTED: 'bg-rose-50 text-rose-700 ring-rose-200',
  FAILED: 'bg-rose-100 text-rose-800 ring-rose-300',
  PENDING_APPROVAL: 'bg-amber-50 text-amber-800 ring-amber-200',
  approve: 'bg-amber-50 text-amber-800 ring-amber-200',
  APPROVED: 'bg-sky-50 text-sky-700 ring-sky-200',
  RECHECKING: 'bg-sky-50 text-sky-700 ring-sky-200',
  EXECUTING: 'bg-indigo-50 text-indigo-700 ring-indigo-200',
  QUARANTINED: 'bg-purple-50 text-purple-700 ring-purple-200',
  quarantine: 'bg-purple-50 text-purple-700 ring-purple-200',
  UNKNOWN: 'bg-orange-50 text-orange-800 ring-orange-200',
  EXPIRED: 'bg-slate-100 text-slate-600 ring-slate-200',
};

export function StatusBadge({ value }: { value?: string }) {
  if (!value) return <span className="text-slate-400">—</span>;
  const cls = STATE_STYLES[value] || 'bg-slate-100 text-slate-700 ring-slate-200';
  return (
    <span className={`inline-flex items-center rounded-md px-2 py-0.5 text-[11px] font-medium ring-1 ring-inset whitespace-nowrap font-mono ${cls}`}>
      {value.toUpperCase()}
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
      className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 font-mono text-xs text-slate-600 hover:bg-slate-100 hover:text-slate-900 transition-colors"
    >
      <span>{short}</span>
      {copied ? <Check className="h-3 w-3 text-emerald-600" /> : <Copy className="h-3 w-3 text-slate-400" />}
    </button>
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

export function formatMoney(args?: Record<string, unknown>): string {
  if (!args) return '—';
  if (typeof args.amount === 'number') {
    return `${args.amount.toLocaleString()} ${typeof args.currency === 'string' ? args.currency : ''}`.trim();
  }
  if (typeof args.total_minor === 'number') {
    return `${(args.total_minor / 100).toFixed(2)} ${typeof args.currency === 'string' ? args.currency : ''}`.trim();
  }
  return '—';
}
