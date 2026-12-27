import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { RefreshCw } from 'lucide-react';
import { api } from '../api';
import { DELEGATION_DAYS, localInput, splitDelegations } from '../approvals';
import { useAuth, useDisplayPerson } from '../AuthContext';
import { PersonField, useApprovers } from '../components/People';
import { formatTime, Note, PageHead, Section } from '../components/ui';
import { fill, useI18n } from '../i18n';
import { explainError } from '../i18n/explain';
import { useGovernance } from '../i18n/governance';
import { usePeople } from '../i18n/people';
import { useWords } from '../i18n/words';
import type { DelegationView } from '../types';

const DAY = 24 * 3600_000;

export function DelegationCard({ item, busy, onEnd }: { item: DelegationView; busy: boolean; onEnd: (id: string) => void }) {
  const { t } = useI18n();
  const { route } = useWords();
  const display = useDisplayPerson();
  const D = usePeople().delegations;
  const [confirming, setConfirming] = useState(false);
  const until = item.active ? fill(D.ends, { time: formatTime(item.ends_at) })
    : item.ended_at ? fill(D.endedBy, { person: item.ended_by || '—', time: formatTime(item.ended_at) }) : fill(D.expired, { time: formatTime(item.ends_at) });
  return (
    <li className="space-y-2 px-4 py-4">
      <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
        <div className="min-w-0 [overflow-wrap:anywhere]">
          <p className="text-[15px] font-semibold text-slate-900">{fill(D.pair, { delegate: display(item.delegate), delegator: display(item.delegator) })}</p>
          <p className="mt-0.5 text-xs text-slate-600" title={item.route_id}>{route(item.route_id)} · {fill(D.from, { time: formatTime(item.created_at) })} · {until}</p>
          {item.reason && <p className="mt-0.5 text-slate-600">{item.reason}</p>}
        </div>
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-[4px] border border-border bg-white px-2 py-0.5 font-mono text-[11px] font-semibold text-slate-800">
          <span className="h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: item.active ? '#16a34a' : '#a1a1aa' }} aria-hidden="true" />
          {item.active ? D.active : D.over}
        </span>
      </div>
      {item.active && !item.usable && <Note kind="warn">{fill(D.unusable, { person: display(item.delegator) })}</Note>}
      <div className="flex flex-wrap items-center gap-2">
        {item.may_end && !confirming && <button type="button" disabled={busy} className="btn-quiet" onClick={() => setConfirming(true)}>{D.end}</button>}
        {item.may_end && confirming && (
          <div role="group" aria-label={D.endConfirm} tabIndex={-1} ref={(el) => el?.focus()} className="flex flex-wrap items-center gap-2">
            <span className="text-slate-800">{D.endConfirm}</span>
            <button type="button" disabled={busy} className="btn-danger" onClick={() => onEnd(item.delegation_id)}>{D.endYes}</button>
            <button type="button" className="btn-quiet" onClick={() => setConfirming(false)}>{t.common.cancel}</button>
          </div>
        )}
        <Link className="btn-link py-2" to={'/audit?action_id=' + encodeURIComponent(`delegation:${item.delegation_id}`)}>{D.trail}</Link>
      </div>
    </li>
  );
}

function List({ title, items, none, busy, onEnd, children }: { title: string; items?: DelegationView[]; none: string; busy: boolean; onEnd: (id: string) => void; children?: React.ReactNode }) {
  return (
    <section className="card">
      <div className="card-head min-h-14"><h2 className="card-title">{title}</h2>{children && <div className="flex flex-wrap items-center gap-x-4 gap-y-2">{children}</div>}</div>
      {!items ? <p className="px-4 pb-3 pt-1 text-slate-600">…</p> : items.length === 0 ? <p className="px-4 pb-3 pt-1 text-slate-600">{none}</p>
        : <ul className="divide-y divide-border">{items.map((d) => <DelegationCard key={d.delegation_id} item={d} busy={busy} onEnd={onEnd} />)}</ul>}
    </section>
  );
}

function NewDelegation({ routes, disabled, onCreate }: {
  routes: string[]; disabled: boolean; onCreate: (body: { route_id: string; delegate: string; ends_at: string; reason: string }) => Promise<boolean>;
}) {
  const { meta } = useAuth();
  const { route: routeWord } = useWords();
  const D = usePeople().delegations;
  const G = useGovernance().delegationUx;
  const known = useApprovers();
  const display = useDisplayPerson();
  const [chosen, setChosen] = useState('');
  const [person, setPerson] = useState('');
  const [until, setUntil] = useState(() => localInput(Date.now() + 7 * DAY));
  const [reason, setReason] = useState('');
  const route = routes.includes(chosen) ? chosen : routes[0];
  const at = Date.parse(until);
  if (!route) return <section className="card p-4 text-slate-600">{D.noRoute}</section>;
  return (
    <form
      className="card space-y-3 px-4 py-3"
      onSubmit={(e) => {
        e.preventDefault();
        void onCreate({ route_id: route, delegate: person.trim(), ends_at: new Date(at).toISOString(), reason: reason.trim() })
          .then((ok) => { if (ok) { setPerson(''); setReason(''); } });
      }}
    >
      <h2 className="card-title">{D.newTitle}</h2>
      <div className="grid items-start gap-3 md:grid-cols-2 xl:grid-cols-[repeat(4,minmax(0,1fr))_auto]">
        <div>
          <label className="label" htmlFor="lend-route">{D.route}</label>
          <select id="lend-route" value={route} onChange={(e) => setChosen(e.target.value)} className="input">
            {routes.map((r) => <option key={r} value={r}>{routeWord(r)}</option>)}
          </select>
        </div>
        <div>
          <label className="label" htmlFor="lend-person">{D.person}</label>
          <PersonField id="lend-person" known={known} exclude={[meta?.approver.approver_id]} value={person} onChange={setPerson} />
        </div>
        <div>
          <label className="label" htmlFor="lend-until">{D.until}</label>
          <input id="lend-until" type="datetime-local" required value={until} min={localInput(Date.now())} max={localInput(Date.now() + DELEGATION_DAYS * DAY)}
            aria-describedby="lend-limit" onChange={(e) => setUntil(e.target.value)} className="input" />
          <p id="lend-limit" className="mt-1 text-xs text-slate-500">{D.limit}</p>
        </div>
        <div>
          <label className="label" htmlFor="lend-reason">{D.reason}</label>
          <input id="lend-reason" value={reason} onChange={(e) => setReason(e.target.value)} placeholder={D.reasonPlaceholder} maxLength={512} className="input" />
        </div>
        <button type="submit" disabled={disabled || !person.trim() || !reason.trim() || Number.isNaN(at)} className="btn-primary justify-self-start xl:mt-[1.625rem]">{D.create}</button>
      </div>
      {person.trim() && !Number.isNaN(at) && (
        <Note>
          <p className="font-medium text-slate-900">
            {fill(reason.trim() ? G.plainSentence : G.plainSentenceNoReason, {
              person: display(person.trim()),
              route: routeWord(route),
              time: formatTime(new Date(at).toISOString()),
              reason: reason.trim(),
            })}
          </p>
          <p className="mt-1 text-xs text-slate-600">
            {fill(D.summary, { person: display(person.trim()), route: routeWord(route), time: formatTime(new Date(at).toISOString()) })}
          </p>
        </Note>
      )}
    </form>
  );
}

export function Delegations() {
  const { token, meta } = useAuth();
  const { t } = useI18n();
  const D = usePeople().delegations;
  const me = meta?.approver;
  const [items, setItems] = useState<DelegationView[]>(); // undefined until they are known
  const [all, setAll] = useState(false);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<{ kind: 'ok' | 'warn' | 'err'; text: string }>();
  const [everyRoute, setEveryRoute] = useState<string[]>([]);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setItems((await api.delegations(token, { all })).items || []);
    } catch (e) {
      setNotice({ kind: 'err', text: explainError(e, t, D.loadErr) });
    } finally {
      setLoading(false);
    }
  }, [token, all, t, D]);
  useEffect(() => { setItems(undefined); void load(); }, [load, me?.approver_id]);

  // "*" itself cannot be lent, so offer the routes that the policies name.
  const holdsAll = !!me?.allowed_routes?.includes('*');
  useEffect(() => {
    if (!holdsAll) return;
    api.activePolicies(token).then(
      ({ policies }) => setEveryRoute([...new Set(policies.flatMap((p) => p.rules.flatMap((r) => (r.approval_route ? [r.approval_route] : []))))].sort()),
      () => {},
    );
  }, [token, holdsAll]);

  const change = async (fn: () => Promise<{ kind: 'ok' | 'warn'; text: string }>) => {
    setBusy(true);
    setNotice(undefined);
    try {
      setNotice(await fn());
      return true;
    } catch (e) {
      setNotice({ kind: 'err', text: explainError(e, t, D.saveErr) });
      return false;
    } finally {
      await load();
      setBusy(false);
    }
  };
  const end = (id: string) => void change(async () => {
    await api.endDelegation(token, id);
    return { kind: 'ok', text: D.ended };
  });
  const { given, received, others, over } = splitDelegations(items || [], me?.approver_id);
  const own = [...new Set([...(me?.allowed_routes || []).filter((r) => r !== '*'), ...(holdsAll ? everyRoute : [])])];

  return (
    <div className="space-y-3">
      <PageHead title={t.console.delegations} />
      {notice && <Note kind={notice.kind}>{notice.text}</Note>}
      <NewDelegation key={me?.approver_id} routes={own} disabled={busy} onCreate={(body) => change(async () => {
        const { delegation, verified } = await api.createDelegation(token, body);
        const text = fill(D.created, { person: delegation.delegate });
        return verified ? { kind: 'ok', text } : { kind: 'warn', text: `${text} ${fill(D.unverified, { person: delegation.delegate })}` };
      })} />
      <div className="grid items-start gap-3 xl:grid-cols-2">
        <List title={D.received} items={items && received} none={D.noneReceived} busy={busy} onEnd={end} />
        <List title={D.given} items={items && given} none={D.noneGiven} busy={busy} onEnd={end}>
          {me?.policy_admin && (
            <label className="flex min-h-6 cursor-pointer items-center gap-2 text-slate-700">
              <input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} className="h-4 w-4 accent-accent-600" />{D.showAll}
            </label>
          )}
          <button type="button" disabled={busy} onClick={() => void load()} className="btn-quiet">
            <RefreshCw className={`h-4 w-4 ${loading ? 'motion-safe:animate-spin' : ''}`} aria-hidden="true" />{t.common.refresh}
          </button>
        </List>
      </div>
      {received.length > 0 && <Link className="btn-link" to="/inbox">{D.openInbox}</Link>}
      {all && <List title={D.all} items={items && others} none={D.noneAll} busy={busy} onEnd={end} />}
      {over.length > 0 && (
        <Section title={D.earlier} meta={<span className="text-slate-500">{over.length}</span>}>
          <ul className="divide-y divide-border">{over.map((d) => <DelegationCard key={d.delegation_id} item={d} busy={busy} onEnd={end} />)}</ul>
        </Section>
      )}
    </div>
  );
}
