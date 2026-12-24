import {
  Activity,
  ArrowRightLeft,
  Ban,
  Bot,
  CheckCircle2,
  CircleHelp,
  Code2,
  Database,
  FileClock,
  GitPullRequest,
  Hourglass,
  Inbox,
  Layers,
  Package,
  PauseCircle,
  Receipt,
  Shield,
  ShieldCheck,
  SlidersHorizontal,
  Users,
  Wallet,
  type LucideIcon,
} from 'lucide-react';

export function BrandMark({ className = 'h-6 w-6' }: { className?: string }) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 36 40" className={`shrink-0 ${className}`} aria-hidden="true">
      <path fill="#09090B" d="M18 1 34 7v10c0 10-6 17-16 22C8 34 2 27 2 17V7z" />
      <path fill="#ffffff" d="m9 19 3-6h15l-3 6zm4 8 3-6h8l-3 6z" />
    </svg>
  );
}

const ART_ICONS: Record<string, LucideIcon> = {
  allowed: CheckCircle2,
  blocked: Ban,
  database: Database,
  frequent: Activity,
  gate: ShieldCheck,
  handover: Users,
  held: PauseCircle,
  heroCode: GitPullRequest,
  hourglass: Hourglass,
  login: Shield,
  merge: GitPullRequest,
  parcel: Package,
  records: FileClock,
  refund: Receipt,
  robot: Bot,
  rules: SlidersHorizontal,
  settlement: Layers,
  stage: ArrowRightLeft,
  tray: Inbox,
  unknown: CircleHelp,
  wallet: Wallet,
};

const ART_DOT: Record<string, string> = {
  allowed: '#16a34a',
  blocked: '#dc2626',
  frequent: '#7c3aed',
  gate: '#d97706',
  held: '#7c3aed',
  hourglass: '#a1a1aa',
  unknown: '#d97706',
};

export type ArtName =
  | 'allowed' | 'blocked' | 'database' | 'frequent' | 'gate' | 'handover'
  | 'held' | 'heroCode' | 'hourglass' | 'login' | 'merge' | 'parcel'
  | 'records' | 'refund' | 'robot' | 'rules' | 'settlement' | 'stage'
  | 'tray' | 'unknown' | 'wallet';

// Monochrome Swiss instrument icon tile — zero colored pastel blobs, capped cleanly so
// legacy empty-state sizes never render huge hollow boxes.
export function Art({ name, className = '' }: { name: ArtName; className?: string }) {
  const Icon = ART_ICONS[name] || Package;
  const dot = ART_DOT[name];
  const compact = className
    .replace(/\bh-(16|20|24)\b/g, 'h-9')
    .replace(/\bw-(16|20|24)\b/g, 'w-9');
  return (
    <span
      aria-hidden="true"
      className={`art relative inline-grid h-7 w-7 shrink-0 place-items-center rounded-[5px] border border-border bg-[#fafafa] text-slate-800 ${compact}`}
    >
      <Icon className="h-[54%] w-[54%] stroke-[1.65]" />
      {dot && (
        <span
          className="absolute -right-0.5 -top-0.5 h-1.5 w-1.5 rounded-full ring-2 ring-white"
          style={{ background: dot }}
        />
      )}
    </span>
  );
}

const TOOLS = new Map<string | undefined, ArtName>([
  ['refund_order', 'refund'],
  ['settle_payee_balance', 'settlement'],
  ['execute_sql', 'database'],
  ['merge_pull_request', 'merge'],
]);

export function ToolTile({ tool, className = 'h-8 w-8' }: { tool?: string; className?: string }) {
  const name = TOOLS.get(tool) || 'parcel';
  const Icon = ART_ICONS[name];
  return (
    <span aria-hidden="true" className={`tile ${className}`}>
      <Icon className="h-[52%] w-[52%] stroke-[1.65]" />
    </span>
  );
}

// Subtle Swiss dot-grid corner matching docs/style.css.
export function Hero({ tool: _tool }: { tool: string }) {
  return (
    <div
      aria-hidden="true"
      className="pointer-events-none absolute inset-0 hidden overflow-hidden rounded-[6px] xl:block"
    >
      <div className="bg-dots absolute right-0 top-0 h-28 w-56 [mask-image:linear-gradient(225deg,#000_18%,transparent_75%)]" />
    </div>
  );
}

// Authentic circuit-rail request flow diagram mirroring docs/index.html (.arch-card).
export function FlowSchematic({ mode }: { mode: 'engineering' | 'commerce' | 'login' }) {
  const sources = mode === 'engineering'
    ? [
        { label: 'Agent / MCP', Icon: Bot },
        { label: 'CI Pipeline', Icon: GitPullRequest },
        { label: 'REST v2', Icon: Code2 },
      ]
    : mode === 'commerce'
      ? [
          { label: 'Support Agent', Icon: Bot },
          { label: 'Settlement', Icon: Layers },
          { label: 'REST v2', Icon: Code2 },
        ]
      : [
          { label: 'Agent / MCP', Icon: Bot },
          { label: 'CI Pipeline', Icon: GitPullRequest },
          { label: 'REST v2', Icon: Code2 },
        ];

  const pillars = ['Identity', 'Facts', 'CEL + SQL', 'Worker + CAS'];
  const outcomes = [
    { code: 'ALLOW', dot: '#16a34a' },
    { code: 'DENY', dot: '#dc2626' },
    { code: 'APPROVE', dot: '#d97706' },
    { code: 'QUARANTINE', dot: '#7c3aed' },
  ];

  return (
    <figure className="rounded-[6px] border border-border bg-white p-4">
      <figcaption className="mb-3 flex items-center gap-2 font-mono text-[11px] text-slate-500">
        <span className="af-circuit-hatch h-2.5 w-4 shrink-0" aria-hidden="true" />
        <span className="uppercase tracking-[0.08em]">Request flow</span>
        <span className="ml-auto">MCP · REST · WASM</span>
      </figcaption>

      <div className="grid grid-cols-3 gap-2 font-mono text-[11px] text-slate-800">
        {sources.map(({ label, Icon }) => (
          <div key={label} className="flex h-9 items-center justify-center gap-1.5 rounded-[5px] border border-slate-300 bg-white px-2">
            <Icon className="h-3.5 w-3.5 shrink-0 stroke-[1.65] text-slate-700" />
            <span className="truncate">{label}</span>
          </div>
        ))}
      </div>

      <svg
        className="block h-11 w-full overflow-visible"
        viewBox="0 0 600 68"
        preserveAspectRatio="none"
        fill="none"
        aria-hidden="true"
      >
        <path id="af-in-a" d="M100 0v13l18 18h82l20 20v17" fill="none" stroke="#d4d4d8" strokeWidth="1.2" vectorEffect="non-scaling-stroke" />
        <path id="af-in-b" d="M300 0v68" fill="none" stroke="#d4d4d8" strokeWidth="1.2" vectorEffect="non-scaling-stroke" />
        <path id="af-in-c" d="M500 0v13l-18 18h-82l-20 20v17" fill="none" stroke="#d4d4d8" strokeWidth="1.2" vectorEffect="non-scaling-stroke" />
        <path d="M96 0h8m192 0h8m192 0h8M216 68h8m72 0h8m72 0h8" fill="none" stroke="#a1a1aa" strokeWidth="1.5" vectorEffect="non-scaling-stroke" />
        <use href="#af-in-a" fill="none" className="af-signal" />
        <use href="#af-in-b" fill="none" className="af-signal af-signal-2" />
        <use href="#af-in-c" fill="none" className="af-signal af-signal-3" />
      </svg>

      <div className="relative mx-auto w-[92%] rounded-[6px] border border-slate-900 bg-white">
        <span aria-hidden="true" className="af-chip-pins absolute right-full top-1/2 h-12 w-1.5 -translate-y-1/2" />
        <span aria-hidden="true" className="af-chip-pins absolute left-full top-1/2 h-12 w-1.5 -translate-y-1/2" />
        <div className="flex items-center justify-between gap-2 border-b border-border px-3.5 py-2.5">
          <span className="inline-flex items-center gap-2 text-sm font-semibold tracking-[-0.03em] text-slate-900">
            <BrandMark className="h-[18px] w-4" />
            Action Firewall
          </span>
          <span className="font-mono text-[11px] text-slate-500">Policy engine · No LLM calls</span>
        </div>
        <ol className="grid grid-cols-2 divide-x divide-y divide-border bg-[#fafafa] font-mono text-[11px] text-slate-800 sm:grid-cols-4 sm:divide-y-0">
          {pillars.map((p, i) => (
            <li key={p} className="px-2 py-2 text-center">
              <span className="block text-[10px] text-slate-500">0{i + 1}</span>
              <span>{p}</span>
            </li>
          ))}
        </ol>
      </div>

      <svg
        className="block h-11 w-full overflow-visible"
        viewBox="0 0 600 68"
        preserveAspectRatio="none"
        fill="none"
        aria-hidden="true"
      >
        <path id="af-out-a" d="M165 0v12l-20 20H95L75 52v16" fill="none" stroke="#d4d4d8" strokeWidth="1.2" vectorEffect="non-scaling-stroke" />
        <path id="af-out-b" d="M255 0v20l-30 30v18" fill="none" stroke="#d4d4d8" strokeWidth="1.2" vectorEffect="non-scaling-stroke" />
        <path id="af-out-c" d="M345 0v20l30 30v18" fill="none" stroke="#d4d4d8" strokeWidth="1.2" vectorEffect="non-scaling-stroke" />
        <path id="af-out-d" d="M435 0v12l20 20h50l20 20v16" fill="none" stroke="#d4d4d8" strokeWidth="1.2" vectorEffect="non-scaling-stroke" />
        <path d="M161 0h8m82 0h8m82 0h8m82 0h8M71 68h8m142 0h8m142 0h8m142 0h8" fill="none" stroke="#a1a1aa" strokeWidth="1.5" vectorEffect="non-scaling-stroke" />
        <use href="#af-out-a" fill="none" className="af-signal" />
        <use href="#af-out-b" fill="none" className="af-signal af-signal-4" />
        <use href="#af-out-c" fill="none" className="af-signal af-signal-3" />
        <use href="#af-out-d" fill="none" className="af-signal af-signal-2" />
      </svg>

      <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
        {outcomes.map((o) => (
          <div key={o.code} className="flex items-center justify-center gap-1.5 rounded-[5px] border border-slate-300 bg-white px-2 py-2 font-mono text-[11px] font-semibold tracking-[0.02em] text-slate-800">
            <span className="h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: o.dot }} />
            <span>{o.code}</span>
          </div>
        ))}
      </div>
    </figure>
  );
}

const STATES: Record<string, ArtName> = {
  SUCCEEDED: 'allowed',
  REJECTED: 'blocked',
  FAILED: 'blocked',
  PENDING_APPROVAL: 'gate',
  QUARANTINED: 'held',
  UNKNOWN: 'unknown',
  EXPIRED: 'hourglass',
};
export const stateArt = (state: string): ArtName => (Object.hasOwn(STATES, state) ? STATES[state] : 'hourglass');
