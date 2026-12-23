import allowed from '../assets/art/allowed.webp';
import blocked from '../assets/art/blocked.webp';
import database from '../assets/art/database.webp';
import frequent from '../assets/art/frequent.webp';
import gate from '../assets/art/gate.webp';
import handover from '../assets/art/handover.webp';
import held from '../assets/art/held.webp';
import heroCode from '../assets/art/hero-code.webp';
import heroOther from '../assets/art/hero-other.webp';
import heroRefund from '../assets/art/hero-refund.webp';
import heroSQL from '../assets/art/hero-sql.webp';
import hourglass from '../assets/art/hourglass.webp';
import login from '../assets/art/login.webp';
import merge from '../assets/art/merge.webp';
import parcel from '../assets/art/parcel.webp';
import records from '../assets/art/records.webp';
import refund from '../assets/art/refund.webp';
import robot from '../assets/art/robot.webp';
import rules from '../assets/art/rules.webp';
import settlement from '../assets/art/settlement.webp';
import stage from '../assets/art/stage.webp';
import tray from '../assets/art/tray.webp';
import unknown from '../assets/art/unknown.webp';
import wallet from '../assets/art/wallet.webp';

const ART = { allowed, blocked, database, frequent, gate, handover, held, heroCode, hourglass, login, merge, parcel, records, refund, robot, rules, settlement, stage, tray, unknown, wallet };
export type ArtName = keyof typeof ART;

// Decoration only: the words next to it say the same.
export function Art({ name, className = '' }: { name: ArtName; className?: string }) {
  return <img src={ART[name]} alt="" draggable={false} className={`art object-contain ${className}`} />;
}

const TOOLS = new Map<string | undefined, [ArtName, string]>([
  ['refund_order', ['refund', heroRefund]],
  ['settle_payee_balance', ['settlement', heroRefund]],
  ['execute_sql', ['database', heroSQL]],
  ['merge_pull_request', ['merge', heroCode]],
]);

// A tool of a bundle has no drawing of its own: it gets a parcel.
export function ToolTile({ tool, className = 'h-9 w-9' }: { tool?: string; className?: string }) {
  return <span className={`tile ${className}`}><Art name={TOOLS.get(tool)?.[0] || 'parcel'} className="h-4/5 w-4/5" /></span>;
}

// The gate with what stands before it, fading into the panel at the top right.
export function Hero({ tool }: { tool: string }) {
  return (
    <div aria-hidden="true" className="pointer-events-none absolute inset-0 hidden overflow-hidden rounded-2xl xl:block">
      <img src={TOOLS.get(tool)?.[1] || heroOther} alt="" draggable={false}
        className="art absolute right-0 -top-8 h-[13rem] w-auto [mask-image:linear-gradient(180deg,#000_72%,transparent),linear-gradient(90deg,transparent,#000_18%)] [mask-composite:intersect]" />
    </div>
  );
}

const STATES: Record<string, ArtName> = {
  SUCCEEDED: 'allowed', REJECTED: 'blocked', FAILED: 'blocked', PENDING_APPROVAL: 'gate',
  QUARANTINED: 'held', UNKNOWN: 'unknown', EXPIRED: 'hourglass',
};
export const stateArt = (state: string): ArtName => (Object.hasOwn(STATES, state) ? STATES[state] : 'hourglass');
