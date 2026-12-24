import { AlertTriangle, Check, CheckCircle2, ChevronRight, Copy, Info } from 'lucide-react';
import { useLayoutEffect, useRef, useState } from 'react';
import { useI18n } from '../i18n';
import { useWords } from '../i18n/words';

// Exact 6px semantic indicator dot colors from docs/style.css (.tone-*).
const STATE_DOT: Record<string, string> = {
  ALLOW: '#16a34a',
  SUCCEEDED: '#16a34a',
  ACTIVE: '#16a34a',
  DENY: '#dc2626',
  REJECTED: '#dc2626',
  FAILED: '#dc2626',
  PENDING_APPROVAL: '#d97706',
  APPROVE: '#d97706',
  UNKNOWN: '#d97706',
  APPROVED: '#2563eb',
  RECHECKING: '#2563eb',
  EXECUTING: '#2563eb',
  QUARANTINED: '#7c3aed',
  QUARANTINE: '#7c3aed',
  EXPIRED: '#a1a1aa',
  NOT_SENT: '#a1a1aa',
};

export function stateDotColor(value?: string): string {
  if (!value) return '#a1a1aa';
  return STATE_DOT[value.toUpperCase()] || '#a1a1aa';
}

// Website .pill grammar: pure white surface + 1px hairline border + 6px status dot.
export function StatusBadge({ value }: { value?: string }) {
  const { state } = useWords();
  const { t } = useI18n();
  if (!value) return <span className="text-slate-400">—</span>;
  const dot = stateDotColor(value);
  return (
    <span
      title={value}
      className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-[4px] border border-border bg-white px-2 py-0.5 font-mono text-[11px] font-semibold tracking-[0.015em] text-slate-800"
    >
      <span className="h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: dot }} aria-hidden="true" />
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
      className="inline-flex min-h-6 items-center gap-1.5 rounded-[4px] px-1 font-mono text-xs text-slate-600 transition-colors hover:bg-slate-100 hover:text-slate-900"
    >
      <span>{short}</span>
      {copied ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5 text-slate-400" />}
    </button>
  );
}

export function Values({ data, wide }: { data?: Record<string, unknown>; wide?: boolean }) {
  const { field, value } = useWords();
  const rows = Object.entries(data || {});
  if (rows.length === 0) return <p className="text-slate-500">—</p>;
  return (
    <dl className={wide ? 'grid gap-x-8 sm:grid-cols-2' : 'divide-y divide-border'}>
      {rows.map(([name, v]) => {
        const code = typeof v === 'object' || name === 'sql';
        return (
          <div key={name} className={code ? 'py-1.5 sm:col-span-full' : 'flex items-baseline justify-between gap-6 py-1.5'}>
            <dt className="shrink-0 font-mono text-xs text-slate-500" title={name}>{field(name)}</dt>
            <dd className={code
              ? 'mt-1.5 overflow-x-auto whitespace-pre-wrap rounded-[5px] border border-border bg-[#f4f4f5] px-3.5 py-2.5 font-mono text-xs text-slate-900'
              : 'min-w-0 text-right font-mono text-xs font-medium text-slate-900 [overflow-wrap:anywhere]'}>{value(name, v, data)}</dd>
          </div>
        );
      })}
    </dl>
  );
}

export function PageHead({ title, children }: { title: string; children?: React.ReactNode }) {
  return (
    <>
      <h1 className="sr-only">{title}</h1>
      {children && <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b border-border pb-2">{children}</div>}
    </>
  );
}

// Website [role="tab"] underline grammar: clean baseline + 2px #2563EB bottom bar.
export function Tabs<K extends string>({ label, items, value, disabled, onChange }: {
  label: string; items: { key: K; label: React.ReactNode; title?: string; badge?: React.ReactNode; urgent?: boolean }[]; value: K; disabled?: boolean; onChange: (key: K) => void;
}) {
  return (
    <div role="group" aria-label={label} className="no-scrollbar flex max-w-full gap-5 overflow-x-auto border-b border-border px-1">
      {items.map((it) => {
        const on = it.key === value;
        return (
          <button
            key={it.key}
            type="button"
            disabled={disabled}
            aria-pressed={on}
            title={it.title}
            onClick={() => onChange(it.key)}
            className={`relative inline-flex shrink-0 items-center gap-2 whitespace-nowrap pb-2.5 pt-1 text-[13px] font-medium transition-colors ${
              on
                ? 'text-slate-900 after:absolute after:inset-x-0 after:-bottom-px after:h-[2px] after:bg-accent-600 after:content-[""]'
                : 'text-slate-500 hover:text-slate-900'
            }`}
          >
            {it.label}
            {it.badge !== undefined && (
              <span className="inline-flex items-center gap-1 rounded-[4px] border border-border bg-white px-1.5 py-0.5 font-mono text-[11px] font-semibold text-slate-700">
                {it.urgent && <span className="h-1.5 w-1.5 rounded-full bg-[#d97706]" aria-hidden="true" />}
                {it.badge}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}

export function useRows(row: number, rest: number, key = ''): [React.RefObject<HTMLElement>, number] {
  const card = useRef<HTMLElement>(null);
  const [rows, setRows] = useState(0);
  useLayoutEffect(() => {
    const fit = () => {
      if (!card.current) return;
      const rem = parseFloat(getComputedStyle(document.documentElement).fontSize) || 16;
      const top = card.current.getBoundingClientRect().top + window.scrollY;
      setRows(Math.max(8, Math.floor(((window.innerHeight - top) / rem - rest) / row)));
    };
    fit();
    window.addEventListener('resize', fit);
    return () => window.removeEventListener('resize', fit);
  }, [row, rest, key]);
  return [card, rows];
}

// Website .callout-box grammar: #fafafa wash + 1px border + 2px semantic left bar.
const NOTE_EDGE = {
  info: 'border-l-slate-900',
  ok: 'border-l-[#16a34a]',
  warn: 'border-l-[#d97706]',
  err: 'border-l-[#dc2626]',
};
const NOTE_ICON = { info: Info, ok: CheckCircle2, warn: AlertTriangle, err: AlertTriangle };
const NOTE_INK = { info: 'text-slate-700', ok: 'text-[#16a34a]', warn: 'text-[#d97706]', err: 'text-[#dc2626]' };

export function Note({ kind = 'info', children, className = '' }: { kind?: keyof typeof NOTE_EDGE; children: React.ReactNode; className?: string }) {
  const Icon = NOTE_ICON[kind];
  return (
    <div role={kind === 'err' ? 'alert' : 'status'} className={`flex items-start gap-2.5 rounded-[5px] border border-border border-l-2 bg-[#fafafa] px-3.5 py-2.5 text-sm text-slate-800 ${NOTE_EDGE[kind]} ${className}`}>
      <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${NOTE_INK[kind]}`} aria-hidden="true" />
      <div className="min-w-0 flex-1 [overflow-wrap:anywhere]">{children}</div>
    </div>
  );
}

export function Section({ title, meta, open, onToggle, children }: { title: string; meta?: React.ReactNode; open?: boolean; onToggle?: (open: boolean) => void; children: React.ReactNode }) {
  return (
    <details open={open} onToggle={onToggle && ((e) => onToggle(e.currentTarget.open))} className="group rounded-[5px] border border-border bg-white">
      <summary className="flex cursor-pointer list-none flex-wrap items-center gap-2 rounded-[5px] px-4 py-2 text-[13px] hover:bg-[#fafafa] [&::-webkit-details-marker]:hidden">
        <ChevronRight className="h-4 w-4 shrink-0 text-slate-400 transition-transform group-open:rotate-90" aria-hidden="true" />
        <span className="font-medium text-slate-900">{title}</span>
        {meta}
      </summary>
      <div className="border-t border-border px-4 py-3">{children}</div>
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
