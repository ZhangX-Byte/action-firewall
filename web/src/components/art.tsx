import {
  Activity,
  ArrowRightLeft,
  Ban,
  Bot,
  CheckCircle2,
  CircleHelp,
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
