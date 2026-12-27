import { currentGrants } from './execution';
import { samePerson } from './releases';
import type { DelegationView, IntentDetailResponse, IntentSummary, RouteView } from './types';

// One way in which the signed-in person can approve a route: with the own right, or with
// that of somebody who has lent it.
export interface Way {
  key: string;
  route: string;
  delegation?: { delegation_id: string; delegator: string; ends_at: string };
}

export function waysOf(routes: RouteView[] = []): Way[] {
  return routes.filter((r) => r.status === 'open' && r.may_approve).flatMap((r) => [
    ...(r.own_right ? [{ key: `${r.route_id}|`, route: r.route_id }] : []),
    ...(r.delegations || []).map((d) => ({ key: `${r.route_id}|${d.delegation_id}`, route: r.route_id, delegation: d })),
  ]);
}

// The own right comes first: nobody should act for somebody else without having to.
export function firstWay(ways: Way[]): string {
  return (ways.find((w) => !w.delegation) || ways[0])?.key || '';
}

// An action that is shown again keeps the choice. If it is gone the person has to choose
// anew, or the button would suddenly act for somebody else.
export function keepWay(key: string, before: Way[], now: Way[]): string {
  if (now.some((w) => w.key === key)) return key;
  return before.length === 0 ? firstWay(now) : '';
}

// What is sent when somebody approves in this way. Without the delegation the gateway
// would take it for an approval with the own right.
export const approvalBy = (way: Way, comment: string) => ({ route_id: way.route, comment, delegation_id: way.delegation?.delegation_id });

// Rejecting needs a delegation only from somebody without any of the routes.
export function rejectWith(detail: IntentDetailResponse, holds: (route: string) => boolean): string | undefined {
  if (detail.intent.required_routes.some(holds)) return undefined;
  return detail.routes?.flatMap((r) => r.delegations || [])[0]?.delegation_id;
}

// A server that does not send the routes: only own rights, as before.
export function routesOf(detail: IntentDetailResponse, holds: (route: string) => boolean): RouteView[] {
  if (detail.routes?.length) return detail.routes;
  if (detail.intent.state !== 'PENDING_APPROVAL') return [];
  const may = !detail.manual_actions || detail.manual_actions.includes('approve');
  const grants = currentGrants(detail);
  return detail.intent.required_routes.map((route) => {
    const grant = grants.find((g) => g.route_id === route);
    const mine = !route.startsWith('m.') && !grant && may && holds(route);
    return { route_id: route, status: grant ? 'granted' : 'open', granted_by: grant?.approved_by, may_approve: mine, own_right: mine, may_reassign: false, delegations: [] };
  });
}

export type Mark = { kind: 'overdue' } | { kind: 'toMe' } | { kind: 'to' | 'for'; person: string };

// What the list says about an action besides its name: is it late, was it handed over, and
// for whom would one act.
export function marksOf(item: IntentSummary, me: string | undefined): Mark[] {
  if (item.state !== 'PENDING_APPROVAL') return [];
  const marks: Mark[] = item.escalated_at ? [{ kind: 'overdue' }] : [];
  const open = (item.routes || []).filter((r) => r.status === 'open');
  const ways = waysOf(open);
  for (const r of open) {
    if (!r.assigned_to) continue;
    if (samePerson(r.assigned_to, me)) marks.push({ kind: 'toMe' });
    else if (!ways.some((w) => w.route === r.route_id)) marks.push({ kind: 'to', person: r.assigned_to });
  }
  if (ways.length && !ways.some((w) => !w.delegation)) {
    marks.push(...[...new Set(ways.map((w) => w.delegation!.delegator))].map((person) => ({ kind: 'for' as const, person })));
  }
  return marks;
}

export const DELEGATION_DAYS = 14;

// The value of an <input type="datetime-local">, in the time zone of the browser.
export function localInput(at: number): string {
  const d = new Date(at);
  return new Date(at - d.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
}

export function splitDelegations(items: DelegationView[], me: string | undefined) {
  const current = items.filter((d) => d.active);
  return {
    // The rights belong to an id byte by byte, but ask samePerson for what is only shown.
    given: current.filter((d) => samePerson(d.delegator, me)),
    received: current.filter((d) => samePerson(d.delegate, me)),
    others: current.filter((d) => !samePerson(d.delegator, me) && !samePerson(d.delegate, me)),
    over: items.filter((d) => !d.active),
  };
}
