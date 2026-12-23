import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { useLocation } from 'react-router-dom';
import { api, ApiError } from './api';
import { useAuth } from './AuthContext';
import { currentGrants, isFinal, isRunning } from './execution';
import { useI18n } from './i18n';
import { explainError } from './i18n/explain';
import type { AuditEvent, DemoAuditSummary, DemoRun, IntentDetailResponse, Ledger, UntrustedAction } from './types';

interface Guide {
  id: string;
  approved: boolean;
  inspected: boolean;
}
const emptyGuide: Guide = { id: '', approved: false, inspected: false };

function useDemoSession() {
  const { token, meta, refreshMeta, loading } = useAuth();
  const { t } = useI18n();
  const enabled = meta?.demo_mode === true;
  const workspace = meta?.demo_workspace || 'tenant_engineering';
  const { pathname } = useLocation();
  const [guide, setGuide] = useState(emptyGuide);
  const [collapsed, setCollapsed] = useState(false);
  const [ledger, setLedger] = useState<Ledger>();
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [run, setRun] = useState<DemoRun>();
  const [detail, setDetail] = useState<IntentDetailResponse>();
  const [error, setError] = useState('');
  const [selfApprovalBlockedMsg, setSelfApprovalBlockedMsg] = useState('');
  const [active, setActive] = useState('');
  const reading = useRef(0);
  const writing = useRef(false);
  const currentRound = useRef('');
  const prevWorkspace = useRef('');
  const summaries = useRef<Record<string, DemoAuditSummary>>({});
  const response = run?.steps.at(-1)?.response;
  const actionId = response?.action_id;
  const initial = response?.status;
  const known = detail && detail.intent.action_id === actionId ? detail.intent.state : undefined;
  // Read once for the record of the action, and then until it is closed.
  const follow = !isFinal(known);
  const running = isRunning(known || initial);

  const clear = useCallback(() => {
    setRun(undefined);
    setDetail(undefined);
    setGuide(emptyGuide);
    setLedger(undefined);
    setEvents([]);
    setCollapsed(false);
    setSelfApprovalBlockedMsg('');
    setError('');
    summaries.current = {};
  }, []);

  // Clear local inspector state cleanly when switching demo workspaces.
  useEffect(() => {
    if (!enabled) return;
    if (prevWorkspace.current && prevWorkspace.current !== workspace) {
      currentRound.current = '';
      clear();
    }
    prevWorkspace.current = workspace;
  }, [enabled, workspace, clear]);

  const findPendingApproval = useCallback(async (request: UntrustedAction, actorID?: string): Promise<string | undefined> => {
    try {
      const list = await api.listIntents(token, {
        state: 'PENDING_APPROVAL', tool_name: request.tool.name, actor_id: actorID, limit: 50,
      });
      const details = await Promise.all(
        list.items.map(item => api.getIntent(token, item.action_id).catch(() => undefined)),
      );
      const match = details.find(item => {
        const action = item?.intent.action;
        if (!action || action.tool.name !== request.tool.name || action.target.type !== request.target.type || action.target.id !== request.target.id) {
          return false;
        }
        return Object.entries(request.arguments).every(([key, value]) => JSON.stringify(action.arguments[key]) === JSON.stringify(value));
      });
      return match?.intent.action_id;
    } catch {
      return undefined;
    }
  }, [token]);

  const rememberRun = useCallback((result: DemoRun) => {
    for (const step of result.steps) {
      if (!step.response.action_id) continue;
      const amount = typeof step.request.arguments.total_minor === 'number'
        ? step.request.arguments.total_minor
        : typeof step.request.arguments.amount === 'number'
          ? step.request.arguments.amount * 100
          : undefined;
      summaries.current[step.response.action_id] = {
        amount_minor: amount,
        target_id: step.request.target.id,
      };
    }
  }, []);

  // Keep the submission snapshots across routes. Only a change to this exact
  // intent can advance its After snapshot. A fresh round invalidates both.
  const refresh = useCallback(async () => {
    if (!enabled || writing.current || !token) return;
    const seq = ++reading.current;
    const read = (id: string) => api.getIntent(token, id).catch(e => {
      if (e instanceof ApiError && e.status === 404) return undefined;
      throw e;
    });
    try {
      const [current, audit, latest, guided] = await Promise.all([
        api.demoState(token), api.audit(token, { limit: 6 }),
        actionId && follow ? read(actionId) : undefined,
        guide.id && guide.id !== actionId && !guide.approved ? read(guide.id) : undefined,
      ]);
      if (seq !== reading.current) return;
      let state = current;
      const round = state.tenant_id + '/' + state.round;
      const changed = currentRound.current && currentRound.current !== round;
      currentRound.current = round;
      if (changed) {
        clear();
        void refreshMeta();
      } else {
        if (latest && latest.intent.action_id === actionId && latest.intent.tenant_id === state.tenant_id) {
          setDetail(latest);
          if (latest.intent.state !== initial && latest.intent.version !== detail?.intent.version) {
            // The ledger above was read at the same time and may be older than the action.
            state = await api.demoState(token);
            if (seq !== reading.current) return;
            const after = state;
            setRun(prev => prev && { ...prev, after });
          }
        }
        const target = actionId === guide.id ? latest : guided;
        if (target?.intent.state === 'SUCCEEDED' && currentGrants(target).length > 0) {
          setGuide(prev => prev.id === target.intent.action_id && !prev.approved ? { ...prev, approved: true } : prev);
        }
      }
      setLedger(state);
      setEvents((audit.events || [])
        .filter(e => e.tenant_id === state.tenant_id)
        .map(e => summaries.current[e.action_id]
          ? { ...e, demo_summary: summaries.current[e.action_id] }
          : e));
    } catch {
      if (seq === reading.current) {
        setLedger(undefined);
        setEvents([]);
        setError(t.playground.inspector.refreshError);
      }
    }
  }, [enabled, token, actionId, follow, initial, guide.id, guide.approved, detail?.intent.version, clear, refreshMeta, t.playground.inspector.refreshError]);

  useEffect(() => {
    if (!enabled || pathname !== '/playground' || active) return;
    void refresh();
    const timer = window.setInterval(() => { if (!document.hidden) void refresh(); }, running ? 1500 : 6000);
    return () => { reading.current++; window.clearInterval(timer); };
  }, [enabled, pathname, active, running, refresh]);

  const perform = async (id: string, fn: () => Promise<void>) => {
    if (!enabled || writing.current || loading) return;
    writing.current = true;
    reading.current++;
    setError('');
    setActive(id);
    try {
      await fn();
    } catch (e) {
      setError(e instanceof ApiError ? explainError(e, t, e.message) : t.playground.inspector.requestInterrupted);
    } finally {
      writing.current = false;
      setActive('');
    }
  };

  const trigger = (scenario: string) => perform(scenario, async () => {
    setSelfApprovalBlockedMsg('');
    const result = await api.demoTrigger(token, scenario);
    const step = result.steps.at(-1)!;
    // A replay already names the original action.
    const duplicate = !step.response.replayed && result.steps.some(item => item.response.reason_code === 'DUPLICATE_ACTION' || item.response.reason_code === 'DUPLICATE_REFUND' || item.response.reason_code === 'ALREADY_REFUNDED' || item.response.reason_code === 'DUPLICATE_MERGE_ACTION');
    const pendingActionId = duplicate && step.method === 'POST' ? await findPendingApproval(step.request, step.response.actor_id) : undefined;
    const round = result.before.tenant_id + '/' + result.before.round;
    if (currentRound.current && currentRound.current !== round) clear();
    currentRound.current = round;
    setDetail(undefined);
    rememberRun(result);
    setRun({ ...result, pending_action_id: pendingActionId });
    setLedger(result.after);
    if ((scenario === 'pending_approval' || scenario === 'ci_merge_pr_412') && step.response.status === 'PENDING_APPROVAL' && step.response.action_id) {
      setGuide({ ...emptyGuide, id: step.response.action_id });
    }
  });

  const reset = () => perform('reset', async () => {
    await api.demoReset(token);
    currentRound.current = '';
    clear();
    await refreshMeta();
  });

  const allowedRoutes = meta?.approver.allowed_routes || [];
  const canRoute = (r: string) => allowedRoutes.includes('*') || allowedRoutes.includes(r);
  const grantedSet = new Set(currentGrants(detail).map(g => g.route_id));
  const pendingRoutes = (detail?.intent.required_routes || []).filter(r => !grantedSet.has(r));
  const eligiblePendingRoutes = pendingRoutes.filter(canRoute);

  const isEngineering = workspace === 'tenant_engineering';
  const approverId = meta?.approver.approver_id || '';
  const intentIsPending = !!actionId && detail?.intent.action_id === actionId && detail.intent.state === 'PENDING_APPROVAL';

  const canQuickApprove = intentIsPending && (
    (isEngineering && (approverId === 'user_alice' || approverId === 'user_bob') && eligiblePendingRoutes.length > 0) ||
    (!isEngineering && approverId === 'finance_reviewer' && eligiblePendingRoutes.includes('finance'))
  );

  const quickApproveLabel = isEngineering
    ? (approverId === 'user_alice' ? t.playground.inspector.approveAsAlice : t.playground.inspector.approveAsTechLead)
    : t.playground.inspector.approveAsFinance;

  const approve = () => perform('approve', async () => {
    if (!canQuickApprove || !detail) return;
    const shown = detail.intent;
    setSelfApprovalBlockedMsg('');
    if (isEngineering) {
      const routesToApprove = approverId === 'user_alice' ? [eligiblePendingRoutes[0]] : eligiblePendingRoutes;
      try {
        for (const rt of routesToApprove) {
          await api.approve(token, shown, { route_id: rt, comment: `Approved via Playground as ${approverId}` });
        }
        const [latest, state, audit] = await Promise.all([
          api.getIntent(token, shown.action_id),
          api.demoState(token),
          api.audit(token, { limit: 6 }),
        ]);
        setDetail(latest);
        setLedger(state);
        setRun(prev => prev && { ...prev, after: state });
        setEvents((audit.events || []).filter(e => e.tenant_id === state.tenant_id));
        if (latest.intent.state === 'SUCCEEDED') {
          setGuide(prev => prev.id === latest.intent.action_id ? { ...prev, approved: true } : prev);
        }
      } catch (e) {
        if (e instanceof ApiError && e.status === 403 && e.message.includes('SELF_APPROVAL_FORBIDDEN')) {
          setSelfApprovalBlockedMsg(t.playground.inspector.selfApprovalDetail);
          const audit = await api.audit(token, { limit: 6 }).catch(() => null);
          if (audit) setEvents((audit.events || []).filter(ev => ev.tenant_id === meta?.approver.tenant_id));
          return;
        }
        throw e;
      }
      return;
    }
    await api.approve(token, shown, { route_id: 'finance' });
  });

  const inspected = useCallback((audit?: AuditEvent[]) => {
    setGuide(prev => prev.approved && !prev.inspected && (!audit || audit.some(e => e.action_id === prev.id))
      ? { ...prev, inspected: true } : prev);
  }, []);

  return {
    run, detail, ledger, events, guide, collapsed, setCollapsed, trigger, reset, refresh,
    canQuickApprove, quickApproveLabel, approve, selfApprovalBlockedMsg, setSelfApprovalBlockedMsg,
    inspected, error, active, busy: !!active || loading,
  };
}

const DemoContext = createContext<ReturnType<typeof useDemoSession> | null>(null);

// In-memory React state belongs to this tab only. No cross-tab storage or bus.
export function DemoProvider({ children }: { children: React.ReactNode }) {
  const session = useDemoSession();
  return <DemoContext.Provider value={session}>{children}</DemoContext.Provider>;
}

export function useDemo() {
  const state = useContext(DemoContext);
  if (!state) throw new Error('DemoProvider is missing');
  return state;
}
