import { ArrowRight, ChevronRight, Fingerprint, ShieldCheck, WalletCards } from 'lucide-react';
import { Link } from 'react-router-dom';
import { useDemo } from '../DemoContext';
import type { DemoRun, DemoStep, Ledger } from '../types';
import { StatusBadge } from './ui';

const money = (minor: number) => '¥' + (minor / 100).toLocaleString('en-US', { maximumFractionDigits: 2 });
const auditURL = (id: string) => '/audit?action_id=' + encodeURIComponent(id);

function target(ledger: Ledger | undefined, id: string) {
  const order = ledger?.orders.find(o => o.order_id === id);
  const account = ledger?.payees.find(p => p.payee_id === id);
  if (order) return {
    version: order.version, amount: order.refunded_minor, name: 'Refunded',
    lines: [['Paid', order.paid_minor], ['Refunded', order.refunded_minor], ['Remaining refundable', order.remaining_refundable_minor]] as const,
  };
  if (account) return {
    version: account.version, amount: account.legacy_available_minor + account.new_available_minor, name: 'Total available',
    lines: [['Legacy available', account.legacy_available_minor], ['New available', account.new_available_minor]] as const,
  };
}

function resultOf(step: DemoStep, current?: string) {
  const r = step.response;
  const state = current || r.status || 'HTTP ' + step.http_status;
  const timedOut = r.status === 'UNKNOWN';
  const duplicate = /DUPLICATE|ALREADY_REFUNDED/.test(r.reason_code || '') || r.matched_rules?.some(id => id.includes('duplicate'));
  const stale = r.failure_reason === 'DOWNSTREAM_VERSION_CONFLICT';
  const blocked = !timedOut && (state === 'REJECTED' || state === 'PENDING_APPROVAL' || stale || r.error === 'invalid_action_body');
  const label = state === 'UNKNOWN' ? 'Payment outcome unknown'
    : timedOut ? 'Manually reconciled. No retry was sent.'
    : duplicate ? 'Duplicate stopped. Reset Demo to run this scenario again.'
    : stale ? 'The order changed after the check. The downstream refused the stale write (409).'
    : state === 'PENDING_APPROVAL' ? 'Waiting for approval. Execution is on hold.'
    : r.reason_code === 'FREQUENCY_LIMIT' ? 'Six actions from the same user reached the 5-in-10-minute limit. Reset Demo to clear the counter.'
    : state === 'QUARANTINED' ? 'The frequency limit paused this request for review.'
    : state === 'SUCCEEDED' ? 'The downstream accepted the write.'
    : r.reason_code === 'OWNER_MISMATCH' ? 'The verified owner differs from the caller. The agent’s claim cannot override it.'
    : r.reason_code === 'CLEAR_EXCEEDS_AVAILABLE' ? 'The new account cannot cover its share. Neither account was debited.'
    : r.error === 'invalid_action_body' ? 'The request tried to set its own identity. The REST schema rejected it before evaluation.'
    : state === 'REJECTED' ? 'The action was rejected before execution.'
    : r.failure_reason || r.error || 'Check the intent and audit trail for details.';
  return { state, duplicate, label, timedOut, blocked };
}

function auditStatus(event: { event_type: string; decision?: string; state?: string }): string {
  return event.decision || event.state || (event.event_type === 'approval.granted' ? 'approve' : event.event_type);
}

function PolicyCheck({ step }: { step: DemoStep }) {
  const { checked, response } = step;
  if (!checked) return <p>{response.error === 'invalid_action_body' ? 'Schema validation failed before the policy check.' : 'No fact snapshot returned.'}</p>;
  const primary = response.hits?.find(hit => hit.decision === response.decision)
    || response.hits?.find(hit => hit.reason_code === response.reason_code);
  const secondary = response.hits?.filter(hit => hit !== primary) || [];
  const fallbackRules = response.matched_rules?.filter(rule => !primary || rule !== primary.rule_id) || [];
  const primaryClass = response.decision === 'deny'
    ? 'bg-rose-700 text-white'
    : response.decision === 'quarantine'
      ? 'bg-purple-700 text-white'
      : response.decision === 'approve'
        ? 'bg-amber-600 text-white'
        : 'bg-emerald-700 text-white';
  return (
    <>
      <p className="font-mono text-[11px]">{checked.source_version} · policy {response.policy_version?.slice(0, 10) || 'unavailable'}</p>
      <div className="mt-2 flex flex-wrap gap-1">
        {Object.entries(checked.facts).map(([k, value]) => (
          <span key={k} className="rounded bg-slate-100 px-1.5 py-1 text-[11px] text-slate-600">
            {k.replace(/_minor$/, '').replaceAll('_', ' ')} <b className="font-medium text-slate-900">
              {typeof value === 'number' ? money(k.endsWith('_minor') ? value : value * 100) : String(value)}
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
      {(secondary.length > 0 || fallbackRules.length > 0) && (
        <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[11px]">
          <span className="text-slate-500">Also matched:</span>
          {secondary.map(hit => (
            <span key={hit.rule_id} className="rounded-full bg-slate-100 px-2 py-1 font-mono text-[10px] text-slate-500" title={`${hit.decision} · ${hit.reason_code}`}>
              {hit.rule_id}
            </span>
          ))}
          {fallbackRules.map(rule => (
            <span key={rule} className="rounded-full bg-slate-100 px-2 py-1 font-mono text-[10px] text-slate-500">
              {rule}
            </span>
          ))}
        </div>
      )}
      {!primary && !response.matched_rules?.length && (
        <p className="mt-2 text-[11px] text-slate-500">No individual rule matched.</p>
      )}
    </>
  );
}

export function ActionInspector({ run }: { run: DemoRun }) {
  const { detail, busy, approve, canQuickApprove } = useDemo();
  const step = run.steps.at(-1)!;
  const { request, response } = step;
  const id = request.target.id;
  const actionId = response.action_id;
  const { label, state, duplicate, timedOut } = resultOf(step, detail?.intent.state);
  const before = target(run.before, id);
  const after = target(run.after, id);
  const pending = ['PENDING_APPROVAL', 'QUARANTINED', 'UNKNOWN'].includes(state);
  const pendingActionId = run.pending_action_id;
  const batch = run.steps.length > 1;
  const amount = request.arguments.total_minor ?? Number(request.arguments.amount) * 100;
  const waiting = detail?.intent.required_routes.filter(r => !detail.approval_grants.some(g => g.route_id === r));
  const change = after && before ? after.amount - before.amount : undefined;

  return (
    <div className="p-4 sm:p-5">
      <ol className="lab-flow">
        <li>
          <strong>Agent proposal</strong>
          <p>{batch ? run.steps.length + ' × ' : ''}{money(Number(amount))} {request.target.type === 'order' ? 'refund' : 'settlement'} · <code>{batch ? 'six orders' : id}</code></p>
          <p className="mt-2 inline-flex items-center rounded-full border border-indigo-200 bg-indigo-50 px-2 py-1 text-[11px] text-indigo-900">
            Caller (verified): <code className="ml-1 font-semibold">{response.actor_id || 'Unavailable'}</code>
          </p>
          {request.evidence_refs && <p>Agent claim · {request.evidence_refs.join(', ')}</p>}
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
          <strong>Policy check{batch && ' · last submission'}</strong>
          <PolicyCheck step={step} />
          {detail?.intent.approved_at && detail.intent.fact_source_version && (
            <p>Rechecked at {detail.intent.fact_source_version}</p>
          )}
        </li>
        <li>
          <strong>Outcome{batch && ' · ' + id}</strong>
          <div className={'lab-outcome ' + (duplicate ? 'duplicate' : state.toLowerCase())}>
            <div className="flex flex-wrap items-center gap-2 font-mono text-sm font-semibold">
              {duplicate && <ShieldCheck size={17} />}{state}
            </div>
            <div className="mt-1 leading-relaxed">{label}</div>
            {state === 'UNKNOWN' && <div className="mt-1">Verify the payment externally. Do not retry.</div>}
            {waiting && waiting.length > 0 && state === 'PENDING_APPROVAL' && <div className="mt-1">Still required · {waiting.join(' + ')}</div>}
            {duplicate && before && before.amount > 0 && request.target.type === 'order' && change === 0 && <div>This order was already refunded. No second refund was issued.</div>}
          </div>
          {before && (
            <div className="lab-compare">
              <div>Before · v{before.version}<b>{money(before.amount)}</b></div>
              <ArrowRight size={16} />
              <div>{timedOut ? 'Last observed' : 'After'} {after && '· v' + after.version}<b>{after ? money(after.amount) : 'Unavailable'}</b></div>
              <div className="col-span-3">{before.name} · {id}{!timedOut && change !== undefined && (
                change === 0 ? ' · No change' : ' · ' + (change > 0 ? '+' : '−') + money(Math.abs(change))
              )}</div>
            </div>
          )}
          {actionId && <div className="mt-3 flex flex-wrap gap-2">
            {canQuickApprove && <button disabled={busy} onClick={() => void approve()} className="lab-cta">Approve as Finance</button>}
            {(pending || pendingActionId) && <Link className={pendingActionId ? 'lab-cta' : 'lab-secondary'} to={'/inbox?state=PENDING_APPROVAL&action_id=' + encodeURIComponent(pendingActionId || actionId)}>
              {pendingActionId ? 'Open pending approval in Inbox →' : 'Open in Action Inbox →'}
            </Link>}
            <Link className={pendingActionId ? 'lab-secondary' : 'lab-cta'} to={auditURL(actionId)}>View audit trail →</Link>
          </div>}
        </li>
      </ol>
      <details className="lab-raw" key={actionId || run.scenario}>
        <summary>{'{ }'} Inspect Raw JSON</summary>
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
  const { ledger, run, detail, events } = useDemo();
  const step = run?.steps.at(-1);
  const id = step?.request.target.id || 'order_approve';
  const record = target(ledger, id);
  const before = target(run?.before, id);
  const after = target(run?.after, id);
  const result = step && resultOf(step, detail?.intent.state);
  const protectedAction = result?.blocked && before && after && before.amount === after.amount && record?.version === after.version;
  return (
    <aside className="grid min-w-0 gap-4">
      <section className="lab-panel">
        <h2><span className="flex items-center gap-2"><WalletCards size={16} />Live Ledger</span>{ledger && <span className="lab-meta">Round {ledger.round}</span>}</h2>
        {ledger && record ? (
          <div className="p-4">
            <div className="flex items-center justify-between gap-1">
              <code className="font-semibold">{id}</code>
              <span key={id + record.version} className={before && record.version !== before.version ? 'lab-change' : ''}>v{record.version}</span>
            </div>
            {result?.timedOut && <p className="mt-2 text-xs text-amber-800">Last observed only · {result.label}</p>}
            <dl className="mt-2 divide-y divide-slate-100">
              {record.lines.map(([key, value], i) => (
                <div key={key} className="flex flex-wrap justify-between gap-2 py-2.5">
                  <dt className="text-slate-500">{key}</dt>
                  <dd key={id + value} className={'font-mono font-semibold ' + (before && before.lines[i][1] !== value ? 'lab-change' : '')}>{money(value)}</dd>
                </div>
              ))}
            </dl>
            {protectedAction && <div key={step?.response.action_id} className="lab-protected"><ShieldCheck size={16} />Protected · ¥0 moved</div>}
            <details className="lab-all">
              <summary>All orders &amp; accounts ({ledger.orders.length + ledger.payees.length})</summary>
              {ledger.orders.map(o => <div key={o.order_id}><code>{o.order_id} · v{o.version}</code><span>{money(o.refunded_minor)} refunded</span></div>)}
              {ledger.payees.map(p => <div key={p.payee_id}><code>{p.payee_id} · v{p.version}</code><span>{money(p.legacy_available_minor + p.new_available_minor)} available</span></div>)}
            </details>
          </div>
        ) : <p className="p-4 text-slate-500">Waiting for the latest snapshot…</p>}
      </section>
      <section className="lab-panel">
        <h2><span className="flex items-center gap-2"><Fingerprint size={16} />Recent audit</span><Link className="text-xs text-teal-700" to="/audit">View all →</Link></h2>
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
        )) : <p className="p-4 text-xs leading-relaxed text-slate-500">No events in this round. Run a scenario to see its audit trail.</p>}
      </section>
    </aside>
  );
}
