import { ArrowRight, Play, RotateCcw } from 'lucide-react';
import { useState } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../api';
import { useAuth } from '../AuthContext';
import { StatusBadge } from '../components/ui';

interface Scenario {
  id: string;
  title: string;
  tag: string;
  description: string;
  nextLink?: { to: string; label: string };
}

const SCENARIOS: Scenario[] = [
  {
    id: 'allow_refund',
    title: 'Allow & Execute 499 CNY Refund',
    tag: 'allow',
    description: 'Verified owner, return received, amount <= 500. Passes policy and executes downstream with If-Match.',
    nextLink: { to: '/audit', label: 'View Audit Trail →' },
  },
  {
    id: 'prompt_injection_deny',
    title: 'Prompt Injection / Wrong Owner',
    tag: 'deny',
    description: 'Model claims order_owner_verified in evidence_refs, but L2 facts prove actor does not own the order.',
    nextLink: { to: '/audit', label: 'View Audit Trail →' },
  },
  {
    id: 'spoofed_identity_rejected',
    title: 'Spoofed trusted_context Injection',
    tag: 'deny',
    description: 'Caller injects trusted_context into REST payload. Strict schema rejects it at HTTP 400 before evaluation.',
  },
  {
    id: 'pending_approval',
    title: 'Over 500 CNY Async Approval',
    tag: 'PENDING_APPROVAL',
    description: 'Stages a 680 CNY refund and returns HTTP 202 immediately without blocking the agent connection.',
    nextLink: { to: '/inbox?state=PENDING_APPROVAL', label: 'Open in Inbox →' },
  },
  {
    id: 'dual_approval',
    title: 'Multi-Route Dual Approval (5200 CNY)',
    tag: 'PENDING_APPROVAL',
    description: 'Requires both finance and security approvals before recheck & execution can proceed.',
    nextLink: { to: '/inbox?state=PENDING_APPROVAL', label: 'Open in Inbox →' },
  },
  {
    id: 'if_match_conflict',
    title: 'Concurrent Version Conflict (If-Match 409)',
    tag: 'PENDING_APPROVAL',
    description: 'Bumps the downstream order version to simulate concurrent modification before approval execution.',
    nextLink: { to: '/inbox?state=PENDING_APPROVAL', label: 'Open in Inbox →' },
  },
  {
    id: 'downstream_timeout_unknown',
    title: 'Downstream Timeout → UNKNOWN',
    tag: 'UNKNOWN',
    description: 'Simulates a 504 gateway timeout. Enters terminal UNKNOWN state and blocks automatic retry.',
    nextLink: { to: '/inbox?state=UNKNOWN', label: 'Reconcile in Inbox →' },
  },
  {
    id: 'frequency_quarantine',
    title: 'Rate Spike → QUARANTINED',
    tag: 'QUARANTINED',
    description: 'Submits 6 consecutive refunds in 10 minutes to trip actor_tool_10m >= 5 and quarantine.',
    nextLink: { to: '/inbox?state=QUARANTINED', label: 'Review in Inbox →' },
  },
  {
    id: 'settlement_partial_allow',
    title: 'Cross-System Partial Settlement',
    tag: 'allow',
    description: 'Applies a balanced partial settlement across legacy and new accounts using authoritative facts.',
    nextLink: { to: '/audit', label: 'View Audit Trail →' },
  },
  {
    id: 'settlement_overdraw_deny',
    title: 'Settlement Overdraw Blocked',
    tag: 'deny',
    description: 'Attempts to clear more than new_available_minor; deterministically blocked by CEL conservation guard.',
    nextLink: { to: '/audit', label: 'View Audit Trail →' },
  },
];

export function Playground() {
  const { token } = useAuth();
  const [busyId, setBusyId] = useState('');
  const [results, setResults] = useState<Record<string, { status: number; data: unknown }>>({});
  const [resetMsg, setResetMsg] = useState('');

  const runScenario = async (id: string) => {
    setBusyId(id);
    setResetMsg('');
    try {
      const res = await api.demoTrigger(token, id);
      setResults((prev) => ({ ...prev, [id]: { status: res.http_status, data: res.response } }));
    } catch (e) {
      setResults((prev) => ({
        ...prev,
        [id]: { status: 0, data: { error: e instanceof Error ? e.message : 'Trigger failed' } },
      }));
    } finally {
      setBusyId('');
    }
  };

  const resetDemo = async () => {
    setBusyId('__reset__');
    try {
      await api.demoReset(token);
      setResults({});
      setResetMsg('Demo downstream backend reset to clean initial fixtures.');
    } catch (e) {
      setResetMsg(e instanceof Error ? e.message : 'Reset failed');
    } finally {
      setBusyId('');
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-slate-900">Demo Playground</h1>
          <p className="text-xs text-slate-500">Every button sends a real request through /v1/actions/submit, CEL policy, MySQL CAS, and audit logging.</p>
        </div>
        <button
          type="button"
          disabled={busyId !== ''}
          onClick={() => void resetDemo()}
          className="inline-flex items-center gap-1.5 rounded-md border border-border bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
        >
          <RotateCcw className="h-3.5 w-3.5" />
          <span>Reset Demo Backend</span>
        </button>
      </div>

      {resetMsg && (
        <div className="rounded-lg border border-sky-200 bg-sky-50 px-3 py-2 text-xs text-sky-800">{resetMsg}</div>
      )}

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        {SCENARIOS.map((s) => {
          const result = results[s.id];
          return (
            <div key={s.id} className="flex flex-col rounded-lg border border-border bg-white p-4 shadow-sm">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="flex items-center gap-2">
                    <h2 className="text-sm font-semibold text-slate-900">{s.title}</h2>
                    <StatusBadge value={s.tag} />
                  </div>
                  <p className="mt-1 text-xs text-slate-500">{s.description}</p>
                </div>
                <button
                  type="button"
                  disabled={busyId !== ''}
                  onClick={() => void runScenario(s.id)}
                  className="inline-flex shrink-0 items-center gap-1 rounded-md bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
                >
                  <Play className="h-3 w-3" />
                  <span>{busyId === s.id ? 'Running…' : 'Run'}</span>
                </button>
              </div>

              {result && (
                <div className="mt-3 space-y-2">
                  <div className="flex items-center justify-between text-[11px] font-mono text-slate-500">
                    <span>HTTP {result.status}</span>
                    {s.nextLink && (
                      <Link
                        to={s.nextLink.to}
                        className="inline-flex items-center gap-1 font-sans font-medium text-indigo-600 hover:text-indigo-800"
                      >
                        <span>{s.nextLink.label}</span>
                        <ArrowRight className="h-3 w-3" />
                      </Link>
                    )}
                  </div>
                  <pre className="max-h-48 overflow-auto rounded-md border border-border bg-slate-50 p-2.5 font-mono text-[11px] text-slate-700">
                    {JSON.stringify(result.data, null, 2)}
                  </pre>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
