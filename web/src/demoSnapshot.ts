import { currentGrants } from './execution';
import type { AuditEvent, DemoRun, IntentDetailResponse, Ledger } from './types';

export type Guide = { id: string; approved: boolean; inspected: boolean };

interface Readers {
  intent(id: string): Promise<IntentDetailResponse | undefined>;
  ledger(): Promise<Ledger>;
  audit(): Promise<{ events?: AuditEvent[] }>;
}

// A final intent stops polling. Never publish it before its downstream snapshot
// and audit trail have been read, or an effect cleanup can strand the old After.
export async function readDemoSnapshot(read: Readers, actionId?: string, guideId?: string) {
  const [latest, guided] = await Promise.all([
    actionId ? read.intent(actionId) : undefined,
    guideId && guideId !== actionId ? read.intent(guideId) : undefined,
  ]);
  const [state, audit] = await Promise.all([read.ledger(), read.audit()]);
  const own = (row?: IntentDetailResponse) => row?.intent.tenant_id === state.tenant_id ? row : undefined;
  const detail = own(latest);
  const target = guideId === actionId ? detail : own(guided);
  const approvedId = target && target.intent.action_id === guideId && target.intent.state === 'SUCCEEDED'
    && currentGrants(target).length ? guideId : undefined;
  return { state, audit, detail, approvedId };
}

export function advanceSnapshot(run: DemoRun | undefined, detail: IntentDetailResponse, state: Ledger) {
  const response = run?.steps.at(-1)?.response;
  if (!run || response?.action_id !== detail.intent.action_id || response.status === detail.intent.state ||
      run.before.tenant_id !== state.tenant_id || run.before.round !== state.round) return run;
  return { ...run, after: state };
}
