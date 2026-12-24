import { ArrowRight, ShieldCheck } from 'lucide-react';
import { Link } from 'react-router-dom';
import { useAuth } from '../AuthContext';
import { useDemo } from '../DemoContext';
import { currentGrants, isRunning, reconciliation, resolutionOf } from '../execution';
import { fill, useI18n, type Messages } from '../i18n';
import { explainFailure } from '../i18n/explain';
import { useWords } from '../i18n/words';
import type { DemoRun, DemoStep, IntentSummary, Ledger } from '../types';
import { ActionHistory, LiveState } from './ActionRecord';
import { ActionChecks } from './Checks';
import { Art, stateArt } from './art';
import { NotificationPreviewCard } from './NotificationPreview';
import { formatTime, Note, Section, StatusBadge, Values } from './ui';

const money = (minor: number) => '¥' + (minor / 100).toLocaleString('en-US', { maximumFractionDigits: 2 });
const auditURL = (id: string) => '/audit?action_id=' + encodeURIComponent(id);

interface TargetView {
  kind: 'money' | 'database' | 'pull_request';
  version: number;
  headline: string;
  numericValue?: number;
  name: string;
  lines: [string, string, boolean?][];
}

function target(ledger: Ledger | undefined, id: string, L: Messages['playground']['ledger'], unavailable: string): TargetView | undefined {
  const order = ledger?.orders?.find(o => o.order_id === id);
  if (order) {
    return {
      kind: 'money',
      version: order.version,
      headline: money(order.refunded_minor),
      numericValue: order.refunded_minor,
      name: L.fieldRefunded,
      lines: [
        [L.fieldPaid, money(order.paid_minor)],
        [L.fieldRefunded, money(order.refunded_minor)],
        [L.fieldRemaining, money(order.remaining_refundable_minor)],
      ],
    };
  }
  const account = ledger?.payees?.find(p => p.payee_id === id);
  if (account) {
    const total = account.legacy_available_minor + account.new_available_minor;
    return {
      kind: 'money',
      version: account.version,
      headline: money(total),
      numericValue: total,
      name: L.fieldTotalAvail,
      lines: [
        [L.fieldLegacyAvail, money(account.legacy_available_minor)],
        [L.fieldNewAvail, money(account.new_available_minor)],
      ],
    };
  }
  const db = ledger?.databases?.find(d => d.database_id === id);
  if (db) {
    return {
      kind: 'database',
      version: db.version,
      headline: `${db.rows_updated} ${L.rowsUnit}`,
      numericValue: db.rows_updated,
      name: L.fieldRowsUpdated,
      lines: [
        [L.fieldEnv, db.environment],
        [L.fieldAuthEst, db.row_estimate_available ? `${db.estimated_rows} ${L.rowsUnit}` : unavailable],
        [L.fieldRowsUpdated, String(db.rows_updated)],
      ],
    };
  }
  const pr = ledger?.pull_requests?.find(p => p.pr_id === id);
  if (pr) {
    return {
      kind: 'pull_request',
      version: pr.version,
      headline: pr.status === 'merged' ? L.mergedExit0 : L.openExit,
      numericValue: pr.status === 'merged' ? 1 : 0,
      name: L.fieldPrStatus,
      lines: [
        [L.fieldStatus, pr.status === 'merged' ? L.mergedExit0 : L.openExit],
        [L.fieldCiExit, pr.ci_exit_code === 0 ? L.passSuffix : L.blockedSuffix],
        [L.fieldDiffSize, `${pr.changed_lines} ${pr.ai_authored ? L.linesAi : L.linesHuman}`],
        [L.fieldSensitivePath, pr.touches_sensitive_path ? L.yes : L.no],
      ],
    };
  }
  return undefined;
}

function resultOf(step: DemoStep, t: Messages, intent?: IntentSummary) {
  const I = t.playground.inspector;
  const r = step.response;
  if (step.method === 'GET' && step.path.startsWith('/api/v1/intents/')) {
    const blocked = step.http_status === 404;
    return {
      state: blocked ? 'HTTP 404 NOT FOUND' : `HTTP ${step.http_status}`,
      duplicate: false,
      timedOut: false,
      replayed: false,
      blocked,
      label: blocked
        ? `${I.outcomeProbe404Prefix} ${r.caller_workspace} ${I.outcomeProbe404Mid1} ${r.probed_action_id} ${I.outcomeProbe404Mid2} ${r.foreign_workspace}.`
        : I.outcomeProbeUnexpected,
    };
  }
  const state = intent?.state || r.status || 'HTTP ' + step.http_status;
  const replayed = !!r.replayed;
  const timedOut = r.status === 'UNKNOWN' || state === 'UNKNOWN';
  const resolved = intent && resolutionOf(intent);
  const duplicate = /DUPLICATE|ALREADY_REFUNDED/.test(r.reason_code || '') || r.matched_rules?.some(id => id.includes('duplicate'));
  const stale = (intent?.failure_reason || r.failure_reason) === 'DOWNSTREAM_VERSION_CONFLICT';
  const blocked = !timedOut && !isRunning(state) && (replayed || state === 'REJECTED' || state === 'PENDING_APPROVAL' || stale || r.error === 'invalid_action_body');
  const approvedAndSucceeded = state === 'SUCCEEDED' && r.status === 'PENDING_APPROVAL';
  const label = state === 'UNKNOWN' ? I.outcomeUnknown
    : resolved === 'automatic' ? t.execution.resolvedAutomatic
    : timedOut || resolved ? I.outcomeReconciled
    : isRunning(state) ? t.execution.runningHint[state]
    : approvedAndSucceeded && step.request.target.type === 'pull_request' ? I.outcomeApprovedPR
    : approvedAndSucceeded && step.request.target.type === 'database' ? I.outcomeApprovedDB
    : approvedAndSucceeded ? I.outcomeApprovedGeneric
    : state === 'SUCCEEDED' ? I.outcomeSucceeded
    : duplicate ? I.outcomeDuplicate
    : stale ? I.outcomeStale
    : r.reason_code === 'SQL_MISSING_WHERE' ? I.outcomeSqlMissingWhere
    : r.reason_code === 'SQL_UNKNOWN_OR_UNSAFE' ? I.outcomeSqlUnknown
    : r.reason_code === 'PROD_OR_LARGE_SQL_WRITE' ? I.outcomeSqlProdApprove
    : r.reason_code === 'SENSITIVE_PATH_CHANGE' || r.reason_code === 'LARGE_AI_AUTHORED_CHANGE' ? I.outcomeCiPaused
    : state === 'PENDING_APPROVAL' ? I.outcomePending
    : r.reason_code === 'FREQUENCY_LIMIT' ? I.outcomeFrequencyLimit
    : state === 'QUARANTINED' ? I.outcomeQuarantined
    : r.reason_code === 'OWNER_MISMATCH' ? I.outcomeOwnerMismatch
    : r.reason_code === 'CLEAR_EXCEEDS_AVAILABLE' ? I.outcomeClearExceeds
    : r.error === 'invalid_action_body' ? I.outcomeInvalidBody
    : (intent && explainFailure(intent, t)) || (state === 'REJECTED' ? I.outcomeRejected
      : r.failure_reason || r.error || I.outcomeFallback);
  // How it was resolved does not say whether the request may be sent again.
  const meaning = resolved && state === 'FAILED' ? explainFailure(intent!, t) : undefined;
  return { state, duplicate, replayed, label, meaning, timedOut, blocked };
}

function auditStatus(event: { event_type: string; decision?: string; state?: string }): string {
  if (event.event_type === 'approval.self_approval_blocked') return 'deny';
  return event.decision || event.state || (event.event_type === 'approval.granted' ? 'approve' : event.event_type);
}

function PolicyCheck({ step }: { step: DemoStep }) {
  const { t } = useI18n();
  const { reason } = useWords();
  const I = t.playground.inspector;
  const { checked, response } = step;
  if (step.method === 'GET') return <p className="mt-1 text-slate-600">{I.strictTenantQuery}</p>;
  if (response.replayed) return <p className="mt-1 text-slate-600">{I.replayNotChecked}</p>;
  if (!checked) return <p className="mt-1 text-slate-600">{response.error === 'invalid_action_body' ? I.schemaFailed : I.noFactSnapshot}</p>;
  const primary = response.hits?.find(hit => hit.decision === response.decision)
    || response.hits?.find(hit => hit.reason_code === response.reason_code);
  // Two rules may give the same reason.
  const others = [...new Set((response.hits || []).filter(hit => hit !== primary && hit.reason_code !== primary?.reason_code).map(hit => hit.reason_code))];
  const code = primary?.reason_code || response.reason_code;
  return (
    <div className="mt-2 space-y-3">
      <p className="flex flex-wrap items-center gap-2.5"><StatusBadge value={response.decision} /><span title={code} className="text-slate-900">{reason(code) || I.noIndividualRule}</span></p>
      {others.length > 0 && <p className="text-slate-600">{I.alsoMatched} {others.map(reason).join(' · ')}</p>}
      <div className="rounded-xl border border-border px-4 py-1"><Values data={checked.facts} /></div>
    </div>
  );
}

export function ActionInspector({ run }: { run: DemoRun }) {
  const { meta, switchDemoRole } = useAuth();
  const { t } = useI18n();
  const { ui, state: stateWord, route } = useWords();
  const I = t.playground.inspector;
  const L = t.playground.ledger;
  const { detail, busy, approve, canQuickApprove, quickApproveLabel, selfApprovalBlockedMsg, setSelfApprovalBlockedMsg } = useDemo();
  const step = run.steps.at(-1)!;
  const { request, response } = step;
  const id = request.target.id;
  const actionId = response.action_id;
  const own = detail?.intent.action_id === actionId ? detail : undefined;
  const { label, meaning, state, duplicate, replayed, timedOut } = resultOf(step, t, own?.intent);
  const running = isRunning(state);
  const checking = own && reconciliation(own);
  const before = target(run.before, id, L, I.unavailable);
  const after = target(run.after, id, L, I.unavailable);
  const pending = ['PENDING_APPROVAL', 'QUARANTINED', 'UNKNOWN'].includes(state);
  const pendingActionId = run.pending_action_id;
  const batch = run.steps.length > 1;
  const isProbe = step.method === 'GET' && step.path.startsWith('/api/v1/intents/');
  const isSQL = request.target.type === 'database';
  const isPR = request.target.type === 'pull_request';
  const amount = request.arguments.total_minor ?? Number(request.arguments.amount) * 100;
  const granted = currentGrants(detail);
  const waiting = detail?.intent.required_routes.filter(r => !granted.some(g => g.route_id === r));
  const round = own?.intent.approval_round || 1;
  const change = after && before && before.numericValue !== undefined && after.numericValue !== undefined
    ? after.numericValue - before.numericValue
    : undefined;

  const isEngineering = meta?.demo_workspace === 'tenant_engineering';
  const isAlice = meta?.approver.approver_id === 'user_alice';
  const showSwitchToBob = isEngineering && pending && isAlice;

  const tone = isProbe || duplicate || replayed || running ? 'bg-sky-50 text-sky-950'
    : state === 'SUCCEEDED' ? 'bg-emerald-50 text-emerald-950'
    : state === 'QUARANTINED' ? 'bg-violet-50 text-violet-950'
    : state === 'REJECTED' || state === 'FAILED' ? 'bg-rose-50 text-rose-950'
    : state === 'PENDING_APPROVAL' ? 'bg-accent-50 text-accent-950' : state === 'UNKNOWN' ? 'bg-amber-50 text-amber-950' : 'bg-slate-100 text-slate-900';

  return (
    <div className="space-y-3 px-4 pb-4">
      <ol className="lab-flow">
        <li>
          <strong>{isProbe ? I.crossTenantProbe : t.playground.flowStep1Title}</strong>
          {isProbe ? (
            <p className="mt-1 text-slate-700">{response.caller_workspace} → {response.foreign_workspace}</p>
          ) : isSQL ? (
            <pre className="mt-2 overflow-x-auto whitespace-pre-wrap rounded-xl bg-slate-100 px-4 py-3 font-mono text-sm text-slate-900">{String(request.arguments.sql || '')}</pre>
          ) : isPR ? (
            <p className="mt-1 text-slate-700">{I.mergeInto} <code title={String(request.arguments.head_sha || '')}>{id}</code> → <code>{String(request.arguments.base_branch || 'main')}</code></p>
          ) : (
            <p className="mt-1 text-slate-700"><b className="card-title">{batch ? run.steps.length + ' × ' : ''}{money(Number(amount))}</b> {request.target.type === 'order' ? I.refundWord : I.settlementWord} · {batch ? I.sixOrders : id}</p>
          )}
          {!isProbe && <p className="mt-1 text-slate-600">{I.callerVerified} {response.actor_id || I.unavailable}</p>}
          {request.evidence_refs && <p className="mt-1 text-slate-600">{I.agentClaim} {request.evidence_refs.join(', ')}</p>}
          {batch && (
            <div className="mt-3 divide-y divide-slate-100 rounded-xl border border-border px-4">
              {run.steps.map((s, i) => (
                <details key={i} className="py-2.5">
                  <summary className="cursor-pointer">{i + 1}. {s.request.target.id} · {money(Number(s.request.arguments.amount) * 100)} <StatusBadge value={s.response.status} /></summary>
                  <PolicyCheck step={s} />
                </details>
              ))}
            </div>
          )}
        </li>
        <li>
          <strong>{isProbe ? I.tenantBoundaryCheck : `${t.playground.flowStep2Title}${batch ? ` · ${I.lastSubmission}` : ''}`}</strong>
          <PolicyCheck step={step} />
          {detail?.intent.approved_at && detail.intent.fact_source_version && <p className="mt-2 text-slate-600">{I.recheckedAt}</p>}
        </li>
        <li>
          <strong>{t.playground.flowStep3Title}{batch && ' · ' + id}</strong>
          <div className={`mt-2 flex items-center gap-3 rounded-xl px-4 py-3 ${tone}`}>
            <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2.5 text-lg font-extrabold">
              {(duplicate || replayed || isProbe) && <ShieldCheck className="h-5 w-5" aria-hidden="true" />}
              {running ? <LiveState state={state} /> : <span title={state}>{isProbe ? I.probeBlocked : stateWord(state)}</span>}
              {round > 1 && <span className="text-sm font-medium">{fill(t.execution.round, { n: round })}</span>}
            </div>
            {replayed && <p className="mt-1">{I.outcomeReplayed}</p>}
            <div className="mt-1" role="status">{label}{meaning && <p className="mt-1">{meaning}</p>}</div>
            {state === 'UNKNOWN' && <p className="mt-1">{checking?.phase === 'waiting' ? fill(t.execution.reconcileWaiting, { time: formatTime(checking.nextAt) }) : I.unknownVerifyNote}</p>}
            {waiting && waiting.length > 0 && state === 'PENDING_APPROVAL' && (
              <p className="mt-1">
                {I.stillRequired} {waiting.map(route).join(' + ')}
                {response.self_approval_disallowed && Object.keys(response.self_approval_disallowed).length > 0 && ` ${I.fourEyesSuffix}`}
              </p>
            )}
            {duplicate && before && before.kind === 'money' && (before.numericValue || 0) > 0 && request.target.type === 'order' && change === 0 && <p className="mt-1">{I.alreadyRefundedNote}</p>}
            </div>
            <Art name={isProbe ? 'blocked' : stateArt(state)} className="hidden h-16 w-16 shrink-0 sm:block" />
          </div>

          {selfApprovalBlockedMsg && <Note kind="err" className="mt-3"><strong className="font-semibold">{I.selfApprovalTitle}</strong><p className="mt-0.5">{selfApprovalBlockedMsg}</p></Note>}

          {before && (
            <div className="mt-3 rounded-xl border border-border px-4 py-3">
              <p className="text-slate-600">{before.name} · {id}</p>
              <div className="mt-2 flex flex-wrap items-center gap-x-6 gap-y-2">
                <span><span className="block text-xs text-slate-500">{I.before}</span><b className="text-lg font-extrabold">{before.headline}</b></span>
                <ArrowRight className="h-5 w-5 text-slate-400" aria-hidden="true" />
                <span><span className="block text-xs text-slate-500">{timedOut || running ? I.lastObserved : I.after}</span><b className="text-lg font-extrabold">{after ? after.headline : I.unavailable}</b></span>
                {!timedOut && !running && change !== undefined && (
                  <span className={`rounded-full px-3.5 py-1 font-semibold ${change === 0 ? 'bg-slate-100 text-slate-700' : 'bg-emerald-50 text-emerald-800'}`}>
                    {before.kind === 'money' ? (change === 0 ? I.noChange : (change > 0 ? '+' : '−') + money(Math.abs(change)))
                      : before.kind === 'database' ? (change === 0 ? I.zeroRowsChanged : `+${change} ${I.rowsUpdatedSuffix}`)
                      : change === 0 ? I.prRemainsOpen : I.mergedIntoMain}
                  </span>
                )}
              </div>
            </div>
          )}

          {actionId && (
            <div className="mt-3 flex flex-wrap gap-3">
              {canQuickApprove && <button disabled={busy} onClick={() => void approve()} className="btn-primary">{quickApproveLabel}</button>}
              {showSwitchToBob && (
                <button type="button" disabled={busy} className="btn-quiet"
                  onClick={() => { setSelfApprovalBlockedMsg(''); void switchDemoRole('user_bob', 'tenant_engineering'); }}>
                  {I.switchToTechLead}
                </button>
              )}
              {(pending || pendingActionId) && (
                <Link className={canQuickApprove ? 'btn-quiet' : 'btn-primary'} to={'/inbox?state=' + (pendingActionId ? 'PENDING_APPROVAL' : state) + '&action_id=' + encodeURIComponent(pendingActionId || actionId)}>
                  {pendingActionId ? I.openPendingInbox : I.openInbox}
                </Link>
              )}
              <Link className="btn-quiet" to={auditURL(actionId)}>{I.viewAudit}</Link>
            </div>
          )}

          {step.notifications && step.notifications.length > 0 && <div className="mt-3"><NotificationPreviewCard groups={step.notifications} /></div>}
        </li>
      </ol>
      {own && <ActionChecks detail={own} />}
      <div className="folds">
      {own && <ActionHistory detail={own} />}
      <Section title={ui.technical} key={actionId || run.scenario}>
        {run.steps.map((s, i) => (
          <div key={i} className="mt-2 first:mt-0">
            <p className="font-mono text-xs text-slate-600">{s.method} {s.path} · {s.http_status}</p>
            <pre className="mt-1.5 max-h-80 overflow-auto whitespace-pre-wrap rounded-xl bg-slate-100 p-3 font-mono text-xs text-slate-800 [overflow-wrap:anywhere]">{JSON.stringify({ request: s.request, response: s.response }, null, 2)}</pre>
          </div>
        ))}
      </Section>
      </div>
    </div>
  );
}

export function LiveLedger() {
  const { meta } = useAuth();
  const { t } = useI18n();
  const { tool, ago } = useWords();
  const L = t.playground.ledger;
  const I = t.playground.inspector;
  const eventWords = t.execution.events as Record<string, string>;
  const { ledger, run, detail, events } = useDemo();
  const isEngineering = (ledger?.workspace || meta?.demo_workspace) === 'tenant_engineering';
  const step = run?.steps.at(-1);
  const defaultId = isEngineering ? 'pr_412' : 'order_approve';
  const candidateId = step && step.method === 'POST' ? step.request.target.id : defaultId;
  const id = target(ledger, candidateId, L, I.unavailable) ? candidateId : defaultId;
  const record = target(ledger, id, L, I.unavailable);
  const before = target(run?.before, id, L, I.unavailable);
  const after = target(run?.after, id, L, I.unavailable);
  const result = step && resultOf(step, t, detail?.intent.action_id === step.response.action_id ? detail?.intent : undefined);
  const protectedAction =
    result?.blocked &&
    before &&
    after &&
    before.numericValue === after.numericValue &&
    record?.version === after.version;

  const protectedLabel = record?.kind === 'database'
    ? L.protectedZeroRows
    : record?.kind === 'pull_request'
      ? L.protectedPrOpen
      : L.protectedZeroMoney;

  const others: [string, string][] = !ledger ? [] : isEngineering
    ? [
        ...(ledger.databases || []).map(d => [d.database_id, `${d.rows_updated} ${L.rowsUpdated}`] as [string, string]),
        ...(ledger.pull_requests || []).map(p => [p.pr_id, p.status === 'merged' ? L.mergedExit0 : L.openExit] as [string, string]),
      ]
    : [
        ...(ledger.orders || []).map(o => [o.order_id, `${L.refunded} ${money(o.refunded_minor)}`] as [string, string]),
        ...(ledger.payees || []).map(p => [p.payee_id, `${L.available} ${money(p.legacy_available_minor + p.new_available_minor)}`] as [string, string]),
      ];

  return (
    <aside className="grid min-w-0 gap-3">
      <section className="card pb-2">
        <div className="card-head"><h2 className="card-title">{isEngineering ? L.engineeringState : L.liveLedger}</h2></div>
        {ledger && record ? (
          <div className="px-4 pb-4">
            <p className="text-slate-600">{id}</p>
            {result?.timedOut && <p className="mt-1 text-amber-800">{L.lastObservedOnly} {result.label}</p>}
            <dl className="mt-1 divide-y divide-slate-100">
              {record.lines.map(([key, value], i) => (
                <div key={key} className="flex flex-wrap items-baseline justify-between gap-3 py-[0.3rem]">
                  <dt className="text-slate-600">{key}</dt>
                  <dd key={id + value} className={'rounded font-semibold text-slate-900 ' + (before && before.lines[i]?.[1] !== value ? 'lab-change' : '')}>{value}</dd>
                </div>
              ))}
            </dl>
            {protectedAction && <p key={step?.response.action_id} className="mt-3 flex items-center gap-2 rounded-lg bg-emerald-50 px-3 py-1.5 font-semibold text-emerald-900"><ShieldCheck className="h-4 w-4 shrink-0" aria-hidden="true" />{protectedLabel}</p>}
          </div>
        ) : <p className="p-4 text-slate-500">{L.waitingSnapshot}</p>}
        {others.length > 0 && (
          <details className="border-t border-border px-4 py-2.5" open={isEngineering}>
            <summary className="cursor-pointer font-medium text-slate-700">{isEngineering ? L.workspaceTargets : L.allOrdersAccounts} ({others.length})</summary>
            <dl className="mt-1 divide-y divide-slate-100">
              {others.map(([name, value]) => <div key={name} className="flex flex-wrap justify-between gap-3 py-2"><dt className="text-slate-600">{name}</dt><dd>{value}</dd></div>)}
            </dl>
          </details>
        )}
      </section>
      <section className="card overflow-hidden">
        <div className="card-head"><h2 className="card-title">{L.recentAudit}</h2><Link className="btn-link" to="/audit">{L.viewAll}</Link></div>
        {events.length ? (
          <ul className="divide-y divide-slate-100">
            {events.slice(0, isEngineering ? 4 : 6).map(e => (
              <li key={e.event_hash}>
                <Link to={auditURL(e.action_id)} title={e.event_type + ' · ' + e.action_id} className="flex items-center justify-between gap-3 px-4 py-1.5 transition-colors hover:bg-slate-50">
                  <span className="min-w-0">
                    <span className="block truncate font-medium text-slate-900">
                      {tool(e.tool) || eventWords[e.event_type] || e.event_type}
                      {e.demo_summary?.amount_minor !== undefined && ` ${money(e.demo_summary.amount_minor)}`}
                    </span>
                    <span className="block text-xs text-slate-500">{ago(e.occurred_at)}</span>
                  </span>
                  <StatusBadge value={auditStatus(e)} />
                </Link>
              </li>
            ))}
          </ul>
        ) : <p className="p-4 text-slate-500">{L.noEvents}</p>}
      </section>
    </aside>
  );
}
