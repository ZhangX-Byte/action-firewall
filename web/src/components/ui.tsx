import { AlertTriangle, Ban, Check, CheckCircle2, ChevronRight, CircleHelp, Clock, Copy, Hourglass, Info, PauseCircle, XCircle, type LucideIcon } from 'lucide-react';
import { useLayoutEffect, useRef, useState } from 'react';
import { useI18n } from '../i18n';
import { useWords } from '../i18n/words';

// How the console is built:
// - Classes card, btn-*, input, label, pick, tile and table-head are in index.css, pictures in art.tsx.
// - No text below text-xs. font-mono only for what one copies or compares: IDs, hashes, code.
// - Codes of the server go through useWords(); the code itself stays in the tooltip
//   or under "Technical details".
// - Navy for the button that goes on, orange for where one is and what waits for a person,
//   status colors only for how an action stands.

const GOOD = 'bg-emerald-100 text-emerald-900';
const BAD = 'bg-rose-100 text-rose-800';
const WAITS = 'bg-accent-100 text-accent-800';
const MOVES = 'bg-sky-100 text-sky-900';
const HELD = 'bg-violet-100 text-violet-800';
const OPEN = 'bg-amber-100 text-amber-900';
const PLAIN = 'bg-slate-100 text-slate-700';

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
    <span title={value} className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-semibold ${cls}`}>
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
      className="inline-flex min-h-6 items-center gap-1.5 rounded px-1 font-mono text-xs text-slate-600 transition-colors hover:bg-slate-100 hover:text-slate-900"
    >
      <span>{short}</span>
      {copied ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5 text-slate-400" />}
    </button>
  );
}

// Names and values in two columns that a person can read. JSON is under "Technical details".
export function Values({ data, wide }: { data?: Record<string, unknown>; wide?: boolean }) {
  const { field, value } = useWords();
  const rows = Object.entries(data || {});
  if (rows.length === 0) return <p className="text-slate-500">—</p>;
  return (
    <dl className={wide ? 'grid gap-x-8 sm:grid-cols-2' : 'divide-y divide-slate-100'}>
      {rows.map(([name, v]) => {
        const code = typeof v === 'object' || name === 'sql';
        return (
          <div key={name} className={code ? 'py-1.5 sm:col-span-full' : 'flex items-baseline justify-between gap-6 py-[0.3rem]'}>
            <dt className="shrink-0 text-slate-600" title={name}>{field(name)}</dt>
            <dd className={code
              ? 'mt-1.5 overflow-x-auto whitespace-pre-wrap rounded-xl bg-slate-100 px-4 py-3 font-mono text-sm text-slate-900'
              : 'min-w-0 text-right font-semibold text-slate-900 [overflow-wrap:anywhere]'}>{value(name, v, data)}</dd>
          </div>
        );
      })}
    </dl>
  );
}

// The head of every page is one row: what the page is, what one can switch, what one can do.
// The menu says already which page this is, so the title is only for screen readers. The
// row exists for what one can switch or press here; without that there is none.
export function PageHead({ title, children }: { title: string; children?: React.ReactNode }) {
  return (
    <>
      <h1 className="sr-only">{title}</h1>
      {children && <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">{children}</div>}
    </>
  );
}

// What one of several shows: states, tools or parts of a page.
export function Tabs<K extends string>({ label, items, value, disabled, onChange }: {
  label: string; items: { key: K; label: React.ReactNode; title?: string; badge?: React.ReactNode; urgent?: boolean }[]; value: K; disabled?: boolean; onChange: (key: K) => void;
}) {
  return (
    <div role="group" aria-label={label} className="no-scrollbar flex max-w-full gap-1 overflow-x-auto rounded-xl bg-white p-1 shadow-tile">
      {items.map((it) => (
        <button key={it.key} type="button" disabled={disabled} aria-pressed={it.key === value} title={it.title} onClick={() => onChange(it.key)}
          className={`inline-flex shrink-0 items-center gap-2 whitespace-nowrap rounded-lg px-3 py-1.5 text-sm font-semibold transition-colors ${it.key === value ? 'bg-accent-100 text-accent-700' : 'text-slate-700 hover:bg-slate-100'}`}>
          {it.label}
          {it.badge !== undefined && <span className={`min-w-[1.375rem] rounded-full px-1.5 text-center text-xs ${it.urgent ? 'bg-accent-600 text-white' : 'bg-slate-200 text-slate-600'}`}>{it.badge}</span>}
        </button>
      ))}
    </div>
  );
}

// How many rows of a list fit on the screen, so that nobody has to scroll for it: 0 until
// that is known. The ref goes on the card of the list. Both sizes are in rem: a row, and all
// that belongs to the card or stands below it except the rows. The key names what moves
// the card. An error message is not part of it: it would load the list again.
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

const NOTE = {
  info: 'bg-sky-50 text-sky-950',
  ok: 'bg-emerald-50 text-emerald-950',
  warn: 'bg-amber-50 text-amber-950',
  err: 'bg-rose-50 text-rose-900',
};
const NOTE_ICON = { info: Info, ok: CheckCircle2, warn: AlertTriangle, err: AlertTriangle };
const NOTE_INK = { info: 'text-sky-700', ok: 'text-emerald-700', warn: 'text-amber-700', err: 'text-rose-700' };

export function Note({ kind = 'info', children, className = '' }: { kind?: keyof typeof NOTE; children: React.ReactNode; className?: string }) {
  const Icon = NOTE_ICON[kind];
  return (
    <div role={kind === 'err' ? 'alert' : 'status'} className={`flex items-start gap-3 rounded-xl px-4 py-2 text-sm ${NOTE[kind]} ${className}`}>
      <Icon className={`mt-0.5 h-5 w-5 shrink-0 ${NOTE_INK[kind]}`} aria-hidden="true" />
      <div className="min-w-0 flex-1 [overflow-wrap:anywhere]">{children}</div>
    </div>
  );
}

export function Section({ title, meta, open, onToggle, children }: { title: string; meta?: React.ReactNode; open?: boolean; onToggle?: (open: boolean) => void; children: React.ReactNode }) {
  return (
    <details open={open} onToggle={onToggle && ((e) => onToggle(e.currentTarget.open))} className="group rounded-xl border border-border bg-white">
      <summary className="flex cursor-pointer list-none flex-wrap items-center gap-2 rounded-xl px-4 py-2 text-sm hover:bg-slate-50 [&::-webkit-details-marker]:hidden">
        <ChevronRight className="h-4 w-4 shrink-0 text-slate-400 transition-transform group-open:rotate-90" aria-hidden="true" />
        <span className="font-semibold text-slate-900">{title}</span>
        {meta}
      </summary>
      <div className="px-4 pb-3">{children}</div>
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
