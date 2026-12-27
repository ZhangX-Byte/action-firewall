import { CheckCircle2, ChevronDown, Clock, Info, UserRound } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { api } from '../api';
import { useAuth, useDisplayPerson } from '../AuthContext';
import type { Mark } from '../approvals';
import { fill } from '../i18n';
import { useGovernance } from '../i18n/governance';
import { usePeople } from '../i18n/people';
import { useWords } from '../i18n/words';
import { samePerson } from '../releases';
import type { ApproverIdentity, IntentSummary, KnownApprovers, Reassignment, RouteView } from '../types';
import { formatTime, Section } from './ui';

export function AccountFacts({ who }: { who: ApproverIdentity }) {
  const { route } = useWords();
  const A = usePeople().account;
  const own = who.allowed_routes || [];
  const routes = own.includes('*') ? A.allRoutes : own.map(route).join(', ') || A.noRoutes;
  return (
    <>
      <p className="text-slate-500">{A.title}</p>
      <p className="font-semibold text-slate-900 [overflow-wrap:anywhere]">{who.approver_id}</p>
      {who.policy_admin && <p className="mt-1 inline-flex items-center gap-1.5 rounded-[4px] border border-border bg-white px-2 py-0.5 font-mono text-[11px] font-semibold text-slate-800"><span className="h-1.5 w-1.5 rounded-full bg-accent-600" />{A.admin}</p>}
      <dl className="mt-3 space-y-2">
        {[[A.tenant, who.tenant_id], [A.routes, routes], [A.by, who.issuer || A.token]].map(([name, value]) => (
          <div key={name}><dt className="text-slate-500">{name}</dt><dd className="text-slate-900 [overflow-wrap:anywhere]">{value}</dd></div>
        ))}
      </dl>
    </>
  );
}

// The box hangs on the nearest positioned parent, so that it also fits on a phone.
export function Account({ who }: { who: ApproverIdentity }) {
  const A = usePeople().account;
  const box = useRef<HTMLDetailsElement>(null);
  useEffect(() => {
    const close = (e: Event) => {
      if (box.current && !box.current.contains(e.target as Node)) box.current.open = false;
    };
    document.addEventListener('pointerdown', close);
    document.addEventListener('focusin', close);
    return () => {
      document.removeEventListener('pointerdown', close);
      document.removeEventListener('focusin', close);
    };
  }, []);
  return (
    <details
      ref={box}
      className="min-w-0"
      onKeyDown={(e) => {
        if (e.key !== 'Escape' || !box.current?.open) return;
        box.current.open = false;
        box.current.querySelector('summary')?.focus();
      }}
    >
      <summary title={`${A.title}: ${who.approver_id}`} className="flex h-[32px] min-w-0 cursor-pointer list-none items-center gap-1.5 rounded-[5px] border border-border bg-white px-2.5 text-xs font-medium text-slate-800 hover:border-slate-300 hover:bg-[#fafafa] [&::-webkit-details-marker]:hidden">
        <UserRound className="h-3.5 w-3.5 shrink-0 text-slate-500" aria-hidden="true" />
        <span className="max-w-[8rem] truncate sm:max-w-[11rem]">{who.approver_id}</span>
        <ChevronDown className="h-3.5 w-3.5 shrink-0 text-slate-400" aria-hidden="true" />
      </summary>
      <div className="absolute right-0 top-full z-40 mt-1 w-72 max-w-[calc(100vw-2rem)] rounded-md border border-border bg-white p-4 text-sm shadow-panel">
        <AccountFacts who={who} />
      </div>
    </details>
  );
}

// known is undefined while it is loading.
export function PersonField({ id, known, exclude, value, onChange }: {
  id: string; known?: KnownApprovers; exclude: (string | undefined)[]; value: string; onChange: (name: string) => void;
}) {
  const P = usePeople().picker;
  const display = useDisplayPerson();
  const names = (known?.approvers || []).filter((name) => !exclude.some((other) => samePerson(name, other)));
  if (known && !known.complete) {
    return (
      <>
        <input id={id} list={`${id}-names`} value={value} onChange={(e) => onChange(e.target.value)} placeholder={P.type}
          aria-describedby={`${id}-hint`} autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={128} className="input" />
        <datalist id={`${id}-names`}>{names.map((name) => <option key={name} value={name} />)}</datalist>
        <p id={`${id}-hint`} className="mt-1 text-slate-500">{P.hint}</p>
      </>
    );
  }
  if (known && names.length === 0) return <p id={id} className="mt-1.5 text-slate-600">{P.none}</p>;
  return (
    <select id={id} disabled={!known} value={value} onChange={(e) => onChange(e.target.value)} className="input">
      <option value="">{P.choose}</option>
      {names.map((name) => <option key={name} value={name}>{display(name)}</option>)}
    </select>
  );
}

export function useApprovers(route?: string, wanted = true): KnownApprovers | undefined {
  const { token } = useAuth();
  const [known, setKnown] = useState<{ route?: string } & KnownApprovers>();
  useEffect(() => {
    if (!wanted) return;
    let current = true;
    // Without the list a name can still be typed; the server checks it.
    api.approvers(token, route).catch(() => ({ approvers: [], complete: false })).then((k) => { if (current) setKnown({ ...k, route }); });
    return () => { current = false; };
  }, [token, route, wanted]);
  return known?.route === route ? known : undefined;
}

export function HandOver({ intent, routes, disabled, defaultOpen, bare, onSend }: {
  intent: IntentSummary; routes: RouteView[]; disabled: boolean; defaultOpen?: boolean; bare?: boolean; onSend: (body: { route_id: string; assign_to: string; reason: string }) => void;
}) {
  const { meta } = useAuth();
  const { route: routeWord } = useWords();
  const H = usePeople().handOver;
  const G = useGovernance().delegationUx;
  const [open, setOpen] = useState(Boolean(defaultOpen || bare));
  const [chosen, setChosen] = useState('');
  const [person, setPerson] = useState('');
  const [reason, setReason] = useState('');
  const route = routes.find((r) => r.route_id === chosen) || routes[0];
  const known = useApprovers(route?.route_id, open);
  if (!route) return null;
  // A policy admin may name themselves.
  const exclude = [intent.actor_id, intent.subject_id, route.assigned_to, ...(meta?.approver.policy_admin ? [] : [meta?.approver.approver_id])];
  const trimmedPerson = person.trim();
  const inDirectory = Boolean(trimmedPerson && known?.approvers.some((name) => samePerson(name, trimmedPerson)));
  const form = (
    <form
      className="space-y-3"
      onSubmit={(e) => {
        e.preventDefault();
        onSend({ route_id: route.route_id, assign_to: trimmedPerson, reason: reason.trim() });
      }}
    >
      <p className="text-slate-600">{H.hint}</p>
      {intent.expires_at && (
        <p className="flex items-center gap-1.5 rounded-[5px] border border-border bg-[#fafafa] px-3 py-2 text-xs text-slate-700">
          <Clock size={13} className="shrink-0 text-slate-500" aria-hidden="true" />
          <span>{fill(G.handOverDeadline, { time: formatTime(intent.expires_at) })}</span>
        </p>
      )}
      {routes.length > 1 && (
        <div>
          <label className="label" htmlFor="hand-route">{H.route}</label>
          <select id="hand-route" value={route.route_id} onChange={(e) => { setChosen(e.target.value); setPerson(''); }} className="input">
            {routes.map((r) => <option key={r.route_id} value={r.route_id}>{routeWord(r.route_id)}</option>)}
          </select>
        </div>
      )}
      <div>
        <label className="label" htmlFor="hand-person">{H.person}</label>
        <PersonField id="hand-person" known={known} exclude={exclude} value={person} onChange={setPerson} />
        {trimmedPerson && (
          <div className="mt-2 space-y-1 rounded-[5px] border border-border bg-[#fafafa] px-3 py-2 text-xs">
            <div className="flex flex-wrap items-center gap-1.5 text-slate-700">
              <span>{G.handOverAccountId}</span>
              <code className="font-mono font-semibold text-slate-900">{trimmedPerson}</code>
            </div>
            {known && (
              <p className={`flex items-start gap-1.5 ${inDirectory ? 'text-emerald-800' : 'text-amber-800'}`}>
                {inDirectory ? (
                  <CheckCircle2 size={13} className="mt-0.5 shrink-0 text-emerald-600" aria-hidden="true" />
                ) : (
                  <Info size={13} className="mt-0.5 shrink-0 text-amber-600" aria-hidden="true" />
                )}
                <span>
                  {inDirectory
                    ? G.handOverRightVerified
                    : known.complete
                      ? G.handOverRightMissing
                      : G.handOverRightUnverified}
                </span>
              </p>
            )}
          </div>
        )}
      </div>
      <div>
        <label className="label" htmlFor="hand-reason">{H.reason}</label>
        <input id="hand-reason" value={reason} onChange={(e) => setReason(e.target.value)} placeholder={H.reasonPlaceholder} maxLength={512} className="input" />
      </div>
      <button type="submit" disabled={disabled || !trimmedPerson || !reason.trim()} className="btn-primary">{H.button}</button>
    </form>
  );
  if (bare) {
    return <div className="panel p-3.5">{form}</div>;
  }
  return (
    <Section title={H.title} open={defaultOpen || undefined} onToggle={setOpen}>
      {form}
    </Section>
  );
}

const MARK_DOT: Record<Mark['kind'], string> = {
  overdue: '#dc2626',
  toMe: '#2563eb',
  to: '#a1a1aa',
  for: '#2563eb',
};

export function Marks({ marks }: { marks: Mark[] }) {
  const I = usePeople().inbox;
  if (!marks.length) return null;
  return (
    <span className="mt-1.5 flex flex-wrap gap-1.5">
      {marks.map((m, i) => (
        <span key={i} className="inline-flex max-w-full items-center gap-1.5 truncate rounded-[4px] border border-border bg-white px-2 py-0.5 font-mono text-[11px] font-semibold text-slate-800">
          <span className="h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: MARK_DOT[m.kind] }} />
          <span className="truncate">{m.kind === 'overdue' ? I.overdue : m.kind === 'toMe' ? I.handedToYou : fill(m.kind === 'to' ? I.handedTo : I.forPerson, { person: m.person })}</span>
        </span>
      ))}
    </span>
  );
}

// Who a route waits for or who has approved it, and how it came to this person.
export function RouteState({ route, handed }: { route: RouteView; handed?: Reassignment }) {
  const { ui } = useWords();
  const I = usePeople().inbox;
  const display = useDisplayPerson();
  const by = display(route.granted_by || '');
  const person = route.granted_on_behalf_of ? fill(I.grantedFor, { person: by, other: display(route.granted_on_behalf_of) }) : by;
  return (
    <span className={`min-w-0 text-right ${route.status === 'granted' ? 'text-emerald-800' : 'text-slate-500'}`}>
      {route.status === 'granted' ? fill(ui.approvedBy, { person }) : route.assigned_to ? fill(I.waitsForPerson, { person: display(route.assigned_to) }) : ui.waitsFor}
      {handed && (
        <span className="mt-0.5 block text-xs text-slate-500">
          {fill(I.history, { by: display(handed.assigned_by), to: display(handed.assigned_to) })}{handed.reason && ` · ${fill(I.reason, { reason: handed.reason })}`}
        </span>
      )}
    </span>
  );
}
