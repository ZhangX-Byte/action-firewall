import { ArrowRight, ChevronRight, Database, Fingerprint, GitPullRequest, ShieldAlert, ShieldCheck, WalletCards } from 'lucide-react';
import { Link } from 'react-router-dom';
import { useAuth } from '../AuthContext';
import { useDemo } from '../DemoContext';
import { currentGrants, isRunning, reconciliation, resolutionOf } from '../execution';
import { fill, useI18n, type Messages } from '../i18n';
import { explainFailure } from '../i18n/explain';
import type { DemoRun, DemoStep, IntentSummary, Ledger } from '../types';
import { ActionRecord, LiveState } from './ActionRecord';
import { ActionChecks } from './Checks';
import { NotificationPreviewCard } from './NotificationPreview';
import { formatTime, StatusBadge } from './ui';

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
      headline: pr.status === 'merged' ? L.mergedExit0 : `${L.openExitPrefix}${pr.ci_exit_code})`,
      numericValue: pr.status === 'merged' ? 1 : 0,
      name: L.fieldPrStatus,
      lines: [
        [L.fieldStatus, pr.status.toUpperCase()],
        [L.fieldCiExit, `${pr.ci_exit_code}${pr.ci_exit_code === 0 ? L.passSuffix : L.blockedSuffix}`],
        [L.fieldDiffSize, `${pr.changed_lines} ${pr.ai_authored ? L.linesAi : L.linesHuman}`],
        [L.fieldSensitivePath, pr.touches_sensitive_path ? 'migrations/ (true)' : 'false'],
      ],
    };
  }
  return undefined;
}

function formatFactValue(key: string, value: string | number | boolean): string {
  if (typeof value === 'boolean') return String(value);
  if (typeof value === 'number') {
    if (key.endsWith('_minor')) return money(value);
    if (key === 'paid_amount' || key === 'refunded_amount') return money(value * 100);
    return String(value);
  }
  return value;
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
  const I = t.playground.inspector;
  const { checked, response } = step;
  if (step.method === 'GET') {
    return (
      <p className="font-mono text-[11px] text-slate-600">
        {I.strictTenantQuery} <code>WHERE tenant_id = ? AND action_id = ?</code> → HTTP {step.http_status}
      </p>
    );
  }
  if (response.replayed) return <p>{I.replayNotChecked}</p>;
  if (!checked) return <p>{response.error === 'invalid_action_body' ? I.schemaFailed : I.noFactSnapshot}</p>;
  const primary = response.hits?.find(hit => hit.decision === response.decision)
    || response.hits?.find(hit => hit.reason_code === response.reason_code);
  const seenRules = new Set<string>(primary ? [primary.rule_id] : []);
  const secondary: { rule_id: string; title?: string }[] = [];
  for (const hit of response.hits || []) {
    if (!seenRules.has(hit.rule_id)) {
      seenRules.add(hit.rule_id);
      secondary.push({ rule_id: hit.rule_id, title: `${hit.decision} · ${hit.reason_code}` });
    }
  }
  for (const rule of response.matched_rules || []) {
    if (!seenRules.has(rule)) {
      seenRules.add(rule);
      secondary.push({ rule_id: rule });
    }
  }
  const primaryClass = response.decision === 'deny'
    ? 'bg-rose-700 text-white'
    : response.decision === 'quarantine'
      ? 'bg-purple-700 text-white'
      : response.decision === 'approve'
        ? 'bg-amber-600 text-white'
        : 'bg-emerald-700 text-white';
  return (
    <>
      <p className="font-mono text-[11px]">{checked.source_version} · policy {response.policy_version?.slice(0, 10) || I.unavailable}</p>
      <div className="mt-2 flex flex-wrap gap-1">
        {Object.entries(checked.facts).map(([k, value]) => (
          <span key={k} className="rounded bg-slate-100 px-1.5 py-1 text-[11px] text-slate-600">
            {k.replace(/_minor$/, '').replaceAll('_', ' ')} <b className="font-medium text-slate-900">
              {formatFactValue(k, value)}
            </b>
          </span>
        ))}
      </div>
      <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[11px]">
        <StatusBadge value={response.decision} />
        {primary && (
          <span className={`rounded-full px-2 py-1 font-mono text-[10px] font-semibold ${primaryClass}`} title={primary.reason_code}>
            {primary.rule_id}
          </span>
        )}
      </div>
      {secondary.length > 0 && (
        <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[11px]">
          <span className="text-slate-500">{I.alsoMatched}</span>
          {secondary.map(item => (
            <span key={item.rule_id} className="rounded-full bg-slate-100 px-2 py-1 font-mono text-[10px] text-slate-500" title={item.title}>
              {item.rule_id}
            </span>
          ))}
        </div>
      )}
      {!primary && !response.matched_rules?.length && (
        <p className="mt-2 text-[11px] text-slate-500">{I.noIndividualRule}</p>
      )}
    </>
  );
}

export function ActionInspector({ run }: { run: DemoRun }) {
  const { meta, switchDemoRole } = useAuth();
  const { t } = useI18n();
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

  return (
    <div className="p-4 sm:p-5">
      <ol className="lab-flow">
        <li>
          <strong>{isProbe ? I.crossTenantProbe : t.playground.flowStep1Title}</strong>
          {isProbe ? (
            <p>
              <code>{step.method} {step.path}</code> · <code>{response.caller_workspace}</code> → <code>{response.foreign_workspace}</code>
            </p>
          ) : isSQL ? (
            <>
              <p><code>execute_sql</code> · <code>{id}</code></p>
              <pre className="mt-2 overflow-x-auto rounded-md border border-slate-200 bg-slate-950 p-2.5 font-mono text-[11px] text-emerald-200">
                {String(request.arguments.sql || '')}
              </pre>
            </>
          ) : isPR ? (
            <>
              <p><code>merge_pull_request</code> · <code>{id}</code> → <code>{String(request.arguments.base_branch || 'main')}</code></p>
              <p className="font-mono text-[11px] text-slate-500">head_sha: {String(request.arguments.head_sha || '').slice(0, 12)}</p>
            </>
          ) : (
            <p>{batch ? run.steps.length + ' × ' : ''}{money(Number(amount))} {request.target.type === 'order' ? I.refundWord : I.settlementWord} · <code>{batch ? I.sixOrders : id}</code></p>
          )}
          {!isProbe && (
            <p className="mt-2 inline-flex items-center rounded-full border border-indigo-200 bg-indigo-50 px-2 py-1 text-[11px] text-indigo-900">
              {I.callerVerified} <code className="ml-1 font-semibold">{response.actor_id || I.unavailable}</code>
            </p>
          )}
          {request.evidence_refs && <p>{I.agentClaim} {request.evidence_refs.join(', ')}</p>}
          {batch && (
            <div className="mt-2 divide-y rounded-lg border px-2">
              {run.steps.map((s, i) => (
                <details key={i} className="py-1.5">
                  <summary className="cursor-pointer text-xs">{i + 1}. {s.request.target.id} · {money(Number(s.request.arguments.amount) * 100)} <StatusBadge value={s.response.status} /></summary>
                  <PolicyCheck step={s} />
                </details>
              ))}
            </div>
          )}
        </li>
        <li>
          <strong>{isProbe ? I.tenantBoundaryCheck : `${t.playground.flowStep2Title}${batch ? ` · ${I.lastSubmission}` : ''}`}</strong>
          <PolicyCheck step={step} />
          {detail?.intent.approved_at && detail.intent.fact_source_version && (
            <p>{I.recheckedAt} {detail.intent.fact_source_version}</p>
          )}
        </li>
        <li>
          <strong>{t.playground.flowStep3Title}{batch && ' · ' + id}</strong>
          <div className={'lab-outcome ' + (isProbe || duplicate || replayed ? 'duplicate' : state.toLowerCase())}>
            <div className="flex flex-wrap items-center gap-2 font-mono text-sm font-semibold">
              {(duplicate || replayed || isProbe) && <ShieldCheck size={17} />}
              {running ? <LiveState state={state} /> : <span>{state}</span>}
              {round > 1 && <span className="text-[11px] font-medium">{fill(t.execution.round, { n: round })}</span>}
              {isPR && (
                <span className={`rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                  state === 'SUCCEEDED' ? 'bg-emerald-700 text-white' : 'bg-amber-700 text-white'
                }`}>
                  {state === 'SUCCEEDED' ? I.ciExitMerged : I.ciExitBlocked}
                </span>
              )}
            </div>
            {replayed && <div className="mt-1 leading-relaxed">{I.outcomeReplayed}</div>}
            <div className="mt-1 leading-relaxed" role="status">{label}{meaning && <p className="mt-1">{meaning}</p>}</div>
            {state === 'UNKNOWN' && (
              <div className="mt-1">{checking?.phase === 'waiting' ? fill(t.execution.reconcileWaiting, { time: formatTime(checking.nextAt) }) : I.unknownVerifyNote}</div>
            )}
            {waiting && waiting.length > 0 && state === 'PENDING_APPROVAL' && (
              <div className="mt-1">
                {I.stillRequired} {waiting.join(' + ')}
                {response.self_approval_disallowed && Object.keys(response.self_approval_disallowed).length > 0 && ` ${I.fourEyesSuffix}`}
              </div>
            )}
            {duplicate && before && before.kind === 'money' && (before.numericValue || 0) > 0 && request.target.type === 'order' && change === 0 && (
              <div>{I.alreadyRefundedNote}</div>
            )}
          </div>

          {selfApprovalBlockedMsg && (
            <div role="alert" className="mt-2.5 flex items-start gap-2 rounded-lg border border-rose-300 bg-rose-50 px-3 py-2.5 text-xs text-rose-900">
              <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5 text-rose-700" />
              <div>
                <div className="font-semibold">{I.selfApprovalTitle}</div>
                <p className="mt-0.5 text-rose-800">{selfApprovalBlockedMsg}</p>
              </div>
            </div>
          )}

          {before && (
            <div className="lab-compare">
              <div>{I.before} · v{before.version}<b>{before.headline}</b></div>
              <ArrowRight size={16} />
              <div>{timedOut || running ? I.lastObserved : I.after} {after && '· v' + after.version}<b>{after ? after.headline : I.unavailable}</b></div>
              <div className="col-span-3">
                {before.name} · {id}
                {!timedOut && !running && change !== undefined && (
                  before.kind === 'money'
                    ? (change === 0 ? ` · ${I.noChange}` : ' · ' + (change > 0 ? '+' : '−') + money(Math.abs(change)))
                    : before.kind === 'database'
                      ? (change === 0 ? ` · ${I.zeroRowsChanged}` : ` · +${change} ${I.rowsUpdatedSuffix}`)
                      : (change === 0 ? ` · ${I.prRemainsOpen}` : ` · ${I.mergedIntoMain}`)
                )}
              </div>
            </div>
          )}

          {step.notifications && step.notifications.length > 0 && (
            <NotificationPreviewCard groups={step.notifications} />
          )}

          {actionId && (
            <div className="mt-3 flex flex-wrap gap-2">
              {canQuickApprove && (
                <button disabled={busy} onClick={() => void approve()} className="lab-cta">
                  {quickApproveLabel}
                </button>
              )}
              {showSwitchToBob && (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => {
                    setSelfApprovalBlockedMsg('');
                    void switchDemoRole('user_bob', 'tenant_engineering');
                  }}
                  className="inline-flex items-center gap-1.5 rounded-md bg-indigo-700 px-3 py-2 text-xs font-semibold text-white hover:bg-indigo-800 disabled:opacity-50"
                >
                  {I.switchToTechLead}
                </button>
              )}
              {(pending || pendingActionId) && (
                <Link className={pendingActionId ? 'lab-cta' : 'lab-secondary'} to={'/inbox?state=' + (pendingActionId ? 'PENDING_APPROVAL' : state) + '&action_id=' + encodeURIComponent(pendingActionId || actionId)}>
                  {pendingActionId ? I.openPendingInbox : I.openInbox}
                </Link>
              )}
              <Link className={pendingActionId || canQuickApprove ? 'lab-secondary' : 'lab-cta'} to={auditURL(actionId)}>
                {I.viewAudit}
              </Link>
            </div>
          )}
        </li>
      </ol>
      {own && <div className="mb-4 space-y-4"><ActionChecks detail={own} /><ActionRecord detail={own} /></div>}
      <details className="lab-raw" key={actionId || run.scenario}>
        <summary>{'{ }'} {I.inspectRawJson}</summary>
        {run.steps.map((s, i) => (
          <div key={i}>
            <p>{s.method} {s.path} · {s.http_status}</p>
            <pre>{JSON.stringify({ request: s.request, response: s.response }, null, 2)}</pre>
          </div>
        ))}
      </details>
    </div>
  );
}

export function LiveLedger() {
  const { meta } = useAuth();
  const { t } = useI18n();
  const L = t.playground.ledger;
  const I = t.playground.inspector;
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

  return (
    <aside className="grid min-w-0 gap-4">
      <section className="lab-panel">
        <h2>
          <span className="flex items-center gap-2">
            {isEngineering ? <Database size={16} /> : <WalletCards size={16} />}
            {isEngineering ? L.engineeringState : L.liveLedger}
          </span>
          {ledger && <span className="lab-meta">{L.round} {ledger.round}</span>}
        </h2>
        {ledger && record ? (
          <div className="p-4">
            <div className="flex items-center justify-between gap-1">
              <code className="font-semibold flex items-center gap-1.5">
                {record.kind === 'pull_request' && <GitPullRequest size={14} className="text-indigo-600" />}
                {id}
              </code>
              <span key={id + record.version} className={before && record.version !== before.version ? 'lab-change' : ''}>v{record.version}</span>
            </div>
            {result?.timedOut && <p className="mt-2 text-xs text-amber-800">{L.lastObservedOnly} {result.label}</p>}
            <dl className="mt-2 divide-y divide-slate-100">
              {record.lines.map(([key, value], i) => (
                <div key={key} className="flex flex-wrap justify-between gap-2 py-2.5">
                  <dt className="text-slate-500">{key}</dt>
                  <dd key={id + value} className={'font-mono font-semibold ' + (before && before.lines[i]?.[1] !== value ? 'lab-change' : '')}>{value}</dd>
                </div>
              ))}
            </dl>
            {protectedAction && <div key={step?.response.action_id} className="lab-protected"><ShieldCheck size={16} />{protectedLabel}</div>}
            {isEngineering ? (
              <details className="lab-all" open>
                <summary>{L.workspaceTargets} ({(ledger.databases?.length || 0) + (ledger.pull_requests?.length || 0)})</summary>
                {(ledger.databases || []).map(d => (
                  <div key={d.database_id}>
                    <code>{d.database_id} · v{d.version}</code>
                    <span>{d.rows_updated} {L.rowsUpdated}</span>
                  </div>
                ))}
                {(ledger.pull_requests || []).map(p => (
                  <div key={p.pr_id}>
                    <code>{p.pr_id} · v{p.version}</code>
                    <span>{p.status === 'merged' ? L.mergedExit0 : `${L.openExitPrefix}${p.ci_exit_code})`}</span>
                  </div>
                ))}
              </details>
            ) : (
              <details className="lab-all">
                <summary>{L.allOrdersAccounts} ({(ledger.orders?.length || 0) + (ledger.payees?.length || 0)})</summary>
                {(ledger.orders || []).map(o => <div key={o.order_id}><code>{o.order_id} · v{o.version}</code><span>{money(o.refunded_minor)} {L.refunded}</span></div>)}
                {(ledger.payees || []).map(p => <div key={p.payee_id}><code>{p.payee_id} · v{p.version}</code><span>{money(p.legacy_available_minor + p.new_available_minor)} {L.available}</span></div>)}
              </details>
            )}
          </div>
        ) : <p className="p-4 text-slate-500">{L.waitingSnapshot}</p>}
      </section>
      <section className="lab-panel">
        <h2><span className="flex items-center gap-2"><Fingerprint size={16} />{L.recentAudit}</span><Link className="text-xs text-teal-700" to="/audit">{L.viewAll}</Link></h2>
        {events.length ? events.map(e => (
          <Link key={e.event_hash} to={auditURL(e.action_id)} className="lab-event" title={e.event_type + ' · ' + e.action_id}>
            <time>{new Date(e.occurred_at).toISOString().slice(11, 19)}</time>
            <StatusBadge value={auditStatus(e)} />
            <span className="truncate">
              {e.demo_summary?.amount_minor !== undefined && e.demo_summary.target_id
                ? `${money(e.demo_summary.amount_minor)} · ${e.demo_summary.target_id}`
                : e.demo_summary?.target_id || e.tool || e.event_type}
            </span>
            <code>{e.event_hash?.slice(0, 6)}</code><ChevronRight size={13} />
          </Link>
        )) : <p className="p-4 text-xs leading-relaxed text-slate-500">{L.noEvents}</p>}
      </section>
    </aside>
  );
}
