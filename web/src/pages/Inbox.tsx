import { CheckCircle2, CircleAlert, Hourglass, RefreshCw, ArrowLeft, ChevronLeft, ChevronRight, Search, X, FileText, Database, ListChecks, UserRoundCheck } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useSearchParams, useOutletContext } from 'react-router-dom';
import { api, ApiError } from '../api';
import { approvalBy, firstWay, keepWay, marksOf, rejectWith, routesOf, waysOf, type Way } from '../approvals';
import { NotificationPreviewCard } from '../components/NotificationPreview';
import { AlertDeliveryBadge, WatchSeverityBadge } from '../components/WatchBuilder';
import { useAuth } from '../AuthContext';
import type { RecordsMemory } from '../components/Layout';
import { RecordRule } from '../components/RecordRule';
import { credentialLiveUntil, currentGrants, isFinal, isRunning, movesByItself, nextRefresh } from '../execution';
import { fill, useI18n } from '../i18n';
import { useMemberLabels } from '../components/MemberApprovals';
import { useCatalog } from '../i18n/catalog';
import { useGovernance } from '../i18n/governance';
import { usePeople } from '../i18n/people';
import { useWords } from '../i18n/words';
import { explainError, explainFailure } from '../i18n/explain';
import { ActionRecord, LiveState, PollNote, ReconcileNote, ReevaluationNote, ResolutionNote, RunningNote, useTimeline } from '../components/ActionRecord';
import { ActionChecks } from '../components/Checks';
import { Art, stateArt, ToolTile } from '../components/art';
import { HandOver, Marks, RouteState } from '../components/People';
import { samePerson } from '../releases';
import { CopyHash, formatTime, Note, Section, StatusBadge, Tabs, Values } from '../components/ui';
import type { ActionSummary, IntentDetailResponse, IntentSummary, ManualAction, ResolveOutcome, QueueCounts, QueueView, Scenario } from '../types';
import { initialQueue, policyRecord, queueTotal } from '../queue';
import { usePolling } from '../usePolling';
import { buildScenarioBuckets } from './Overview';

const VIEWS: QueueView[] = ['actionable_by_me','waiting_others','quarantined','unknown','all'];
const PAGE_SIZE = 40;
const RESOLUTIONS: ResolveOutcome[] = ['SUCCEEDED', 'FAILED', 'NOT_APPLIED'];

interface Notice {
  kind: 'ok' | 'warn' | 'err';
  text: string;
  actionId?: string;
  follow?: boolean; // replaced as soon as the action is no longer running
}

// How long an action waits for its next evaluation at most, unless something is wrong.
const REEVALUATED_WITHIN = 2 * 60_000;

// The group and not its button, so that a second Enter does not confirm.
const focusOnMount = (el: HTMLElement | null) => el?.focus();

const holder = (allowed?: string[] | null) => (route: string) => !!allowed && (allowed.includes('*') || allowed.includes(route));

export function Inbox({ records = false }: { records?: boolean }) {
  const { token, meta, loading: changingRole, switchDemoRole } = useAuth();
  const cat = useCatalog();
  const G = useGovernance();
  const GX = G.inboxUx;
  const members = useMemberLabels();
  const { t } = useI18n();
  const { ui, state: stateWord, tool: toolWord, reason: reasonWord, route: legacyRoute, targetType, amount, ago } = useWords();
  const B = t.inbox;
  const people = usePeople();
  const I = people.inbox;
  const c = t.console;
  const {refreshBadge, records: memory} = useOutletContext<{refreshBadge: () => void; records?: React.MutableRefObject<RecordsMemory>}>();
  const listSeq = useRef(0);
  const listAbort = useRef<AbortController>();
  const [searchParams, setSearchParams] = useSearchParams();
  const tabs = [c.mine, c.waiting, c.held, B.tabUnknown, c.all];
  const view = searchParams.get('view') as QueueView;
  const stateFilter = searchParams.get('state') || '';
  const toolFilter = searchParams.get('tool_name') || '';
  const scenarioFilter = searchParams.get('scenario_id') || '';
  const linked = searchParams.get('action_id') || '';
  const firstLoad = useRef(!records && !view && !linked && !stateFilter && !toolFilter && !scenarioFilter);
  const [defaultView, setDefaultView] = useState<QueueView>('actionable_by_me');
  const combined = view === 'attention' || view === 'exceptions';
  const tab = records ? 'all' : combined || VIEWS.includes(view) ? view : stateFilter === 'QUARANTINED' ? 'quarantined'
    : stateFilter === 'UNKNOWN' ? 'unknown' : linked || stateFilter || toolFilter || scenarioFilter ? 'all' : defaultView;
  const queueHeader = useRef<HTMLElement>(null);
  useEffect(() => {
    const active = queueHeader.current?.querySelector<HTMLButtonElement>('[aria-pressed=true]');
    active?.scrollIntoView({ inline: 'nearest', block: 'nearest' });
  }, [tab]);

  // Catalog metadata for Scenario -> Business Action context & local_gate display names
  const [catalogScenarios, setCatalogScenarios] = useState<Scenario[]>([]);
  const [catalogUnavailable, setCatalogUnavailable] = useState(false);
  const [catalogActions, setCatalogActions] = useState<ActionSummary[]>([]);
  useEffect(() => {
    const ctrl = new AbortController();
    Promise.all([
      api.scenarios(token, ctrl.signal).catch(() => null),
      api.actions(token, ctrl.signal).catch(() => ({ items: [] as ActionSummary[] })),
    ]).then(([sc, act]) => {
      if (ctrl.signal.aborted) return;
      setCatalogUnavailable(!sc);
      setCatalogScenarios(sc?.items || []);
      setCatalogActions(act.items || []);
    });
    return () => ctrl.abort();
  }, [token]);

  const byTool = useMemo(() => new Map(catalogActions.map((a) => [a.tool, a])), [catalogActions]);
  const actionTitle = useCallback(
    (id: string) => {
      const a = byTool.get(id);
      return a?.origin === 'local_gate' && a.description ? a.description : toolWord(id);
    },
    [byTool, toolWord],
  );
  const scenarioBuckets = useMemo(
    () =>
      buildScenarioBuckets(catalogScenarios, catalogActions, !!meta?.demo_mode, {
        engineering: cat('engineering'),
        payments: cat('payments'),
        other: G.overview.otherScenario,
        allLoaded: G.overview.allLoadedActions,
      }),
    [catalogScenarios, catalogActions, meta?.demo_mode, cat, G.overview.otherScenario, G.overview.allLoadedActions],
  );
  const scenarioByTool = useMemo(() => {
    const map = new Map<string, string[]>();
    for (const b of scenarioBuckets) {
      if (b.id === '__all_actions__') continue;
      for (const id of b.tools) {
        const cur = map.get(id) || [];
        if (!cur.includes(b.title)) cur.push(b.title);
        map.set(id, cur);
      }
    }
    return map;
  }, [scenarioBuckets]);

  const [counts,setCounts] = useState<QueueCounts>();
  const [listed,setListed] = useState<QueueView>();
  const recordParams = new URLSearchParams();
  for (const key of ['action_id','tool_name','scenario_id','state','view']) {
    const value = searchParams.get(key);
    if (value && /^[a-z0-9_.:-]{1,128}$/i.test(value)) recordParams.set(key, value);
  }
  const paramsKey = recordParams.toString();
  const [saved] = useState(() => records && memory?.current.params === paramsKey ? memory.current : undefined);
  const [query,setQuery] = useState(saved?.search || '');
  const [search,setSearch] = useState(saved?.search || '');
  const [offset,setOffset] = useState(saved?.offset || 0);
  const [width,setWidth] = useState(366);
  const listPane = useRef<HTMLElement>(null);
  const restoreTop = useRef(saved?.scroll);
  useEffect(() => {
    if (!records || !memory) return;
    memory.current = { params: paramsKey, search, offset, scroll: memory.current.scroll };
    if (listed && restoreTop.current !== undefined) {
      const list = listPane.current?.querySelector('.request-list');
      if (list) list.scrollTop = restoreTop.current;
      restoreTop.current = undefined;
    }
  }, [records, memory, paramsKey, search, offset, listed]);
  const [totalRows,setTotalRows] = useState(0);
  const resize = (value: number) => setWidth(Math.max(340,Math.min(420,value)));
  const [items, setItems] = useState<IntentSummary[]>([]);
  const [selectedId, setSelectedId] = useState<string>(searchParams.get('action_id') || '');
  const [detail, setDetail] = useState<IntentDetailResponse | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [handOverOpen, setHandOverOpen] = useState(false);
  // An action opened by a link or being followed stays open although it is not in the list.
  const pinned = useRef(searchParams.get('action_id') || '');
  const selected = useRef(selectedId);
  const select = useCallback((id: string) => {
    if (selected.current !== id) {
      detailAbortRef.current?.abort();
      ++detailSeqRef.current;
      setDetail(null);
      setReason('');
      setEvidenceRef('');
      setOutcome('');
      setConfirming(false);
      setHandOverOpen(false);
    }
    selected.current = id;
    setSelectedId(id);
  }, []);
  const tenant = useRef(meta?.approver.tenant_id);
  const detailSeqRef = useRef(0);
  const detailAbortRef = useRef<AbortController | null>(null);

  const [wayKey, setWayKey] = useState('');
  const lastWays = useRef<Way[]>([]);
  const [reason, setReason] = useState('');
  const [evidenceRef, setEvidenceRef] = useState('');
  const [outcome, setOutcome] = useState<ResolveOutcome | ''>('');
  const [confirming, setConfirming] = useState(false);
  // An action whose approval was refused because the policy has changed, with the
  // policy version that it was evaluated under.
  const [outdated, setOutdated] = useState<{ id: string; version: string }>();

  useEffect(() => {
    if (query.trim() === search) return;
    const id = window.setTimeout(() => { setOffset(0); setSearch(query.trim()); }, 220);
    return () => window.clearTimeout(id);
  }, [query, search]);

  useEffect(() => {
    if (view || linked || stateFilter || toolFilter || scenarioFilter) firstLoad.current = false;
    pinned.current = linked;
    select(linked);
    setNotice(n => linked && n?.actionId === linked ? n : null);
  }, [linked, view, tab, toolFilter, scenarioFilter, stateFilter, select]);

  const activeScenarioBucket = useMemo(
    () => (scenarioFilter ? scenarioBuckets.find((b) => b.id === scenarioFilter) : undefined),
    [scenarioFilter, scenarioBuckets],
  );

  const readList = useCallback(async () => {
    listAbort.current?.abort();
    const ctrl = new AbortController();
    listAbort.current = ctrl;
    const seq = ++listSeq.current;
    // Filter before pagination. Rendering a translated bucket must never trigger a fetch.
    const result = await api.queue(token,tab,search,toolFilter,offset,ctrl.signal,stateFilter,scenarioFilter).catch(e => {
      if (!ctrl.signal.aborted && seq === listSeq.current) throw e;
    });
    if (!result || seq !== listSeq.current || ctrl.signal.aborted) return;
    if (firstLoad.current) {
      firstLoad.current = false;
      if (!search) {
        const next = initialQueue(result.counts);
        if (next !== tab) {
          setDefaultView(next);
          return;
        }
      }
    }
    if (offset && offset >= result.total) { setOffset(Math.max(0,offset-PAGE_SIZE)); return; }
    setCounts(result.counts);
    setTotalRows(result.total);
    setItems(result.items);
    setListed(tab);
    const id = selected.current;
    if (id && (id === pinned.current || result.items.some(it => it.action_id === id))) return;
    select(matchMedia('(max-width: 900px)').matches ? '' : result.items[0]?.action_id || '');
  }, [token, tab, select, offset, search, toolFilter, stateFilter, scenarioFilter]);

  const loadList = useCallback(async () => {
    setLoading(true);
    const task = readList();
    const seq = listSeq.current;
    try { await task; }
    catch (e) { if (seq === listSeq.current) setNotice({ kind: 'err', text: explainError(e, t, B.loadListErr) }); }
    finally { if (seq === listSeq.current) setLoading(false); }
  }, [readList, t, B.loadListErr]);

  const loadDetail = useCallback(async (actionId: string) => {
    detailAbortRef.current?.abort();
    const seq = ++detailSeqRef.current;
    // Immediately clear stale detail & form inputs while fetching the new intent.
    setDetail(null);
    setWayKey('');
    lastWays.current = [];
    setReason('');
    setEvidenceRef('');
    setOutcome('');
    setConfirming(false);
    setHandOverOpen(false);
    if (!actionId) {
      setDetailLoading(false);
      return;
    }
    const ctrl = new AbortController();
    detailAbortRef.current = ctrl;
    setDetailLoading(true);
    try {
      const d = await api.getIntent(token, actionId, ctrl.signal);
      if (seq !== detailSeqRef.current || ctrl.signal.aborted) return;
      setDetail(d);
      const has = holder(meta?.approver.allowed_routes);
      lastWays.current = waysOf(routesOf(d, (r) => (r.startsWith('m.') ? !!d.routes?.find((v) => v.route_id === r)?.own_right : has(r))));
      setWayKey(firstWay(lastWays.current));
    } catch (e) {
      if (ctrl.signal.aborted || seq !== detailSeqRef.current) return;
      setNotice({ kind: 'err', text: explainError(e, t, B.loadDetailErr) });
    } finally {
      if (seq === detailSeqRef.current) {
        setDetailLoading(false);
      }
    }
  }, [token, meta, B.loadDetailErr]);

  // Unlike loadDetail it keeps what the reviewer has typed.
  const refreshDetail = useCallback(async () => {
    if (!selectedId || selected.current !== selectedId || detailLoading) return;
    const seq = ++detailSeqRef.current;
    const d = await api.getIntent(token, selectedId);
    if (seq !== detailSeqRef.current || selected.current !== selectedId || d.intent.action_id !== selectedId) return;
    setDetail(d);
    // Another evaluation may ask for other routes, and a delegation may have ended.
    const before = lastWays.current;
    const has = holder(meta?.approver.allowed_routes);
    const now = waysOf(routesOf(d, (r) => (r.startsWith('m.') ? !!d.routes?.find((v) => v.route_id === r)?.own_right : has(r))));
    lastWays.current = now;
    setWayKey((key) => keepWay(key, before, now));
  }, [token, meta, selectedId, detailLoading]);

  useEffect(() => {
    if (tenant.current === meta?.approver.tenant_id) return;
    tenant.current = meta?.approver.tenant_id;
    pinned.current = '';
    select('');
    setDetail(null);
    setNotice(null);
  }, [meta?.approver.tenant_id, select]);

  useEffect(() => {
    setListed(undefined);
    void loadList();
    return () => { listSeq.current++; listAbort.current?.abort(); };
  }, [tab, loadList]);

  useEffect(() => {
    void loadDetail(selectedId);
    return () => {
      detailAbortRef.current?.abort();
      ++detailSeqRef.current;
    };
  }, [selectedId, loadDetail]);

  const shown = detail?.intent.action_id === selectedId ? detail.intent : undefined;
  const polling = usePolling(
    shown && movesByItself(shown) ? [shown.action_id, shown.version, shown.reconcile_count, shown.next_run_at].join('|') : '',
    (idle) => shown && nextRefresh(shown, Date.now(), idle),
    refreshDetail,
  );
  usePolling(busy || loading ? '' : tab, () => items.some(it => isRunning(it.state)) ? 5000 : 15000, readList);

  const waitsForPolicy = !!shown && outdated?.id === shown.action_id && shown.state === 'PENDING_APPROVAL' && shown.policy_version === outdated.version;
  const reevaluation = usePolling(
    waitsForPolicy ? `${shown.action_id}|${shown.policy_version}` : '',
    (idle) => (idle < REEVALUATED_WITHIN ? 2000 : undefined),
    refreshDetail,
  );
  useEffect(() => {
    if (!shown || !outdated || waitsForPolicy) return;
    setOutdated(undefined);
    if (outdated.id !== shown.action_id) return;
    setNotice({ kind: 'warn', text: fill(B.reevaluatedNotice, { state: stateWord(shown.state) }), actionId: shown.action_id });
    pinned.current = shown.action_id;
    readList().catch(() => {});
  }, [shown?.action_id, shown?.state, shown?.policy_version, outdated]);
  const timeline = useTimeline(shown);

  // The open action changed by itself: the list and a notice about it are outdated.
  const seen = useRef({ id: '', state: '' });
  useEffect(() => {
    if (!shown) return;
    const before = seen.current;
    seen.current = { id: shown.action_id, state: shown.state };
    if (before.id !== shown.action_id || before.state === shown.state) return;
    pinned.current = shown.action_id;
    readList().catch(() => {});
    if (isRunning(shown.state)) return;
    refreshBadge();
    setNotice((n) => (n?.follow && n.actionId === shown.action_id
      ? { kind: shown.state === 'SUCCEEDED' ? 'ok' : 'warn', text: fill(t.execution.finishedNotice, { state: stateWord(shown.state) }), actionId: n.actionId }
      : n));
  }, [shown?.action_id, shown?.state]);

  const switchTab = (next: QueueView, tool = toolFilter, scId = scenarioFilter) => {
    pinned.current = '';
    select('');
    setOffset(0);
    setNotice(null);
    const params: Record<string, string> = { view: next };
    if (tool) params.tool_name = tool;
    else if (scId) params.scenario_id = scId;
    setSearchParams(params);
  };

  const applyCatalogFilter = (encoded: string) => {
    firstLoad.current = false;
    pinned.current = '';
    select('');
    setOffset(0);
    setNotice(null);
    const params: Record<string, string> = { view: tab };
    if (encoded.startsWith('tool:')) {
      params.tool_name = encoded.slice(5);
    } else if (encoded.startsWith('sc:')) {
      params.scenario_id = encoded.slice(3);
    }
    setSearchParams(params);
  };

  const choose = (id: string) => {
    pinned.current = id;
    select(id);
    const next = new URLSearchParams(records ? recordParams : searchParams);
    next.set('view',tab);
    if (id) next.set('action_id',id); else next.delete('action_id');
    setSearchParams(next,{replace: true});
  };
  // fn returns the action as the server left it and what to tell about it.
  const runAction = async (fn: (targetActionId: string) => Promise<{ intent: IntentSummary; text: string; kind?: Notice['kind'] }>) => {
    // Guard against submitting against a stale detail pane during rapid switching.
    if (busy || changingRole || !detail || detailLoading || !selectedId || selected.current !== selectedId || selectedId !== detail.intent.action_id) {
      setNotice({ kind: 'err', text: B.stillLoadingErr });
      return;
    }
    const targetActionId = detail.intent.action_id;
    ++detailSeqRef.current;
    setBusy(true);
    setNotice(null);
    try {
      const { intent: after, text, kind = 'ok' } = await fn(targetActionId);
      const follow = isRunning(after.state);
      if (selected.current !== targetActionId) return;
      if (!linked) choose(targetActionId);
      pinned.current = targetActionId;
      refreshBadge();
      setNotice({ kind, text: follow ? t.execution.queuedNotice : text, actionId: targetActionId, follow });
      setReason('');
      setEvidenceRef('');
      setOutcome('');
      setConfirming(false);
      setHandOverOpen(false);
      await loadList();
      if (selected.current === targetActionId) await loadDetail(targetActionId);
    } catch (e) {
      if (selected.current !== targetActionId) return;
      const changed = e instanceof ApiError && e.code === 'policy_changed';
      const willAskAgain = changed && detail.intent.state === 'PENDING_APPROVAL';
      if (willAskAgain) setOutdated({ id: targetActionId, version: detail.intent.policy_version });
      // Next to the button there is a note as long as it waits.
      else setNotice({ kind: changed ? 'warn' : 'err', text: explainError(e, t, B.actionFailedErr, credentialLiveUntil(detail)) });
      setConfirming(false);
      // A conflict means that this page shows an old state.
      if (!(e instanceof ApiError) || ![400, 403].includes(e.status)) await refreshDetail().catch(() => {});
    } finally {
      setBusy(false);
    }
  };

  const intentReady = Boolean(detail && !detailLoading && selectedId && detail.intent.action_id === selectedId);
  const intent = intentReady ? detail!.intent : null;
  const actionDisabled = busy || changingRole || loading || !intentReady;
  const { evaluation: evalResult, matched, reason: decisionReason, primary, decision } = policyRecord(intent, timeline?.data?.events);
  const grants = currentGrants(detail);
  const earlierGrants = (detail?.approval_grants || []).filter((g) => !grants.includes(g));
  const grantedSet = new Set(grants.map((g) => g.route_id));
  const allowedRoutes = meta?.approver.allowed_routes || [];
  const hasRoute = holder(allowedRoutes);
  const canApproveRoute = (r: string) => r.startsWith('m.')
    ? !!detail?.routes?.find(v => v.route_id === r)?.own_right
    : hasRoute(r);
  const myId = meta?.approver.approver_id;
  const isSelfActor = Boolean(intent && (samePerson(myId, intent.actor_id) || samePerson(myId, intent.subject_id)));
  const routes = detail && intent ? routesOf(detail, canApproveRoute) : [];
  const routeWord = (id: string) => {
    const record = routes.find(v => v.route_id === id) || detail?.member_steps?.[id];
    return record?.members ? members.slot(record) : id.startsWith('m.') ? cat('byMember') : legacyRoute(id);
  };
  const ways = waysOf(routes);
  const way = ways.find((w) => w.key === wayKey);
  const wayLabel = (w: Way) => fill(w.delegation ? I.onBehalf : I.ownRight, { route: routeWord(w.route), person: w.delegation?.delegator || '' });
  const routeDisallowsSelf = (r: string) => Boolean(evalResult?.self_approval_disallowed?.[r]);

  const remaining = (intent?.required_routes || []).filter(r => !grantedSet.has(r));
  const elsewhere = ways.length ? [] : routes.filter((r) => r.status === 'open' && r.assigned_to && !samePerson(r.assigned_to, myId) && canApproveRoute(r.route_id));
  const selfApprovalBlocked = !!detail && intent?.state === 'PENDING_APPROVAL' && !ways.length && isSelfActor && remaining.some(r => routeDisallowsSelf(r) && (canApproveRoute(r) || routes.some(v => v.route_id === r && v.members?.includes(myId || ''))));
  const managing = !!meta?.approver.can_manage || canApproveRoute('*');
  const pending = intent?.state === 'PENDING_APPROVAL';
  const review = intent?.state === 'QUARANTINED';
  const unknownState = intent?.state === 'UNKNOWN';
  const round = intent?.approval_round || 1;
  const failure = intent && explainFailure(intent, t);
  // The clock of this computer may be off, so this is only a hint; the server decides.
  const liveUntil = detail ? credentialLiveUntil(detail) : undefined;
  const missing = pending && !ways.length && (!remaining.some(canApproveRoute) || elsewhere.length > 0) ? elsewhere[0]?.route_id || remaining[0]
    : review && !managing && !canApproveRoute('quarantine') ? 'quarantine'
    : unknownState && !managing ? '*' : undefined;
  const suggestions = meta?.demo_mode && intent && (pending ? !ways.length || canApproveRoute('*') : !!missing || isSelfActor)
    ? (detail?.demo_reviewers || []).filter(id => meta.demo_roles?.some(role => role.id === id)) : [];
  const may = (action: ManualAction) => detail?.manual_actions?.includes(action) === true;
  const ownAction = isSelfActor && !missing && ((review && !may('release_quarantine')) || (unknownState && !may('resolve_unknown')));
  const sameApprover = pending && !ways.length && !selfApprovalBlocked && remaining.some(canApproveRoute)
    && grants.some((g) => samePerson(g.approved_by, myId) || samePerson(g.on_behalf_of, myId));
  // Before the decision the rule matters, after it what went wrong.
  const reasonCode = pending || review ? evalResult?.reason_code || intent?.failure_reason : intent?.failure_reason || evalResult?.reason_code;
  const total = intent ? amount(intent.action?.arguments) : '';
  const claims = !!(intent?.action?.intent_summary || intent?.action?.evidence_refs?.length);
  const reassignableRoutes = routes.filter((r) => r.may_reassign);
  const previewCount = (detail?.notification_previews?.length || 0) + (detail?.watch_notification_previews?.length || 0);
  const intentScenarios = intent ? scenarioByTool.get(intent.tool_name) : undefined;
  const showDisposition = Boolean(
    intent &&
      (detail?.manual_actions?.length ||
        pending ||
        review ||
        unknownState ||
        suggestions.length > 0),
  );

  const filterSelectValue = toolFilter ? `tool:${toolFilter}` : scenarioFilter ? `sc:${scenarioFilter}` : '';
  const hasRealScenarios = scenarioBuckets.some((b) => b.id !== '__all_actions__');

  const nothing = listed === tab && items.length === 0 && !intent;
  const options = VIEWS.map((key,i) => ({key, label:tabs[i], badge:counts && queueTotal(counts,key)}));
  if (combined) options.unshift({
    key: view, label: view === 'attention' ? cat('attention') : G.overview.cardExceptions,
    badge: counts && queueTotal(counts,view),
  });
  return (
    <div className={'inbox' + (selectedId ? ' showing' : '')}>
      <header className="queues" ref={queueHeader}>
        <h1 className="page-title">{records ? c.records : c.inbox}</h1>
        {records ? <><span className="text-sm">{c.all} · {listed ? totalRows : '—'}</span><Link className="btn-link text-xs" to="/audit">{cat('history')} →</Link></> :
          <Tabs label={ui.status} value={tab} disabled={busy || changingRole} onChange={key => switchTab(key)} items={options}/>}
        <button title={t.common.refresh} aria-label={t.common.refresh} disabled={busy || changingRole} onClick={() => {void loadList(); void loadDetail(selectedId); refreshBadge();}} className="icon-button ml-auto">
          <RefreshCw className={loading ? 'motion-safe:animate-spin' : ''} size={15}/>
        </button>
      </header>
      {catalogUnavailable && <Note kind="warn">{cat('scenarioUnavailable')}</Note>}
      {notice && <Note kind={notice.kind}>{notice.text}
        {notice.actionId && <Link className="btn-link ml-3" to={'/audit?action_id=' + encodeURIComponent(notice.actionId)}>{B.viewAuditTrail}</Link>}
      </Note>}
      <div className="split" style={{'--list-width':width+'px'} as React.CSSProperties}>
        <section ref={listPane} className="requests" aria-label={B.queue}>
          <div className="search-row space-y-2">
            <label className="finder"><Search size={15}/><input type="search" disabled={busy} value={query} aria-label={c.search} placeholder={c.search} onChange={e => {
              firstLoad.current = false;
              setQuery(e.target.value);
              if (linked) choose('');
              pinned.current = '';
            }}/></label>
            {catalogActions.length > 0 && (
              <select
                aria-label={GX.filterAria}
                disabled={busy}
                value={filterSelectValue}
                onChange={(e) => applyCatalogFilter(e.target.value)}
                className="input !mt-0 !min-h-[2rem] !py-1 text-xs"
              >
                <option value="">{GX.filterAll}</option>
                {hasRealScenarios && (
                  <optgroup label={GX.filterScenariosGroup}>
                    {scenarioBuckets.map((b) => (
                      <option key={`sc:${b.id}`} value={`sc:${b.id}`}>
                        {b.title} ({b.tools.length})
                      </option>
                    ))}
                  </optgroup>
                )}
                {hasRealScenarios
                  ? scenarioBuckets.map((b) => (
                      <optgroup key={`grp:${b.id}`} label={`${GX.filterActionsGroup} · ${b.title}`}>
                        {b.tools.map((id) => (
                          <option key={`tool:${id}`} value={`tool:${id}`}>
                            {actionTitle(id)}
                          </option>
                        ))}
                      </optgroup>
                    ))
                  : (
                    <optgroup label={GX.filterActionsGroup}>
                      {catalogActions.map((a) => (
                        <option key={`tool:${a.tool}`} value={`tool:${a.tool}`}>
                          {actionTitle(a.tool)}
                        </option>
                      ))}
                    </optgroup>
                  )}
              </select>
            )}
            {(toolFilter || scenarioFilter || stateFilter) && (
              <div className="flex flex-wrap gap-1.5">
                {(toolFilter || scenarioFilter) && (
                  <button type="button" className="filter !mt-0" onClick={() => switchTab(tab, '', '')}>
                    {toolFilter ? actionTitle(toolFilter) : activeScenarioBucket?.title || scenarioFilter}
                    <X size={12}/>
                  </button>
                )}
                {stateFilter && (
                  <button type="button" className="filter !mt-0" onClick={() => switchTab(tab)}>
                    {stateWord(stateFilter)}
                    <X size={12}/>
                  </button>
                )}
              </div>
            )}
          </div>
          <div className="request-list" key={tab+offset+search+scenarioFilter} onScroll={e => {
            if (records && memory) memory.current.scroll = e.currentTarget.scrollTop;
          }}>
            {listed !== tab ? <p className="empty">{loading ? t.overview.loadingIntents : B.loadListErr}</p> :
              items.length===0 ? <div className="empty">{search || toolFilter || scenarioFilter ? c.noMatch : c.empty}
                {tab !== 'all' && <button className="btn-link mt-3" onClick={() => switchTab('all')}>{c.all} ({counts?.all}) →</button>}
              </div> : items.map(it => {
                const sum = amount(it.action?.arguments);
                const target = it.action?.target?.id || it.action_id;
                const scNames = scenarioByTool.get(it.tool_name);
                return (
                  <button key={it.action_id} type="button" disabled={busy || changingRole} aria-current={it.action_id===selectedId}
                    title={it.action_id} onClick={() => choose(it.action_id)} className="request-item">
                    <span>
                      <ToolTile tool={it.tool_name} className="h-7 w-7"/>
                      <span className="request-title">
                        <b>{actionTitle(it.tool_name)}{sum && <span className="tabular-nums"> · {sum}</span>}</b>{' '}
                        <code>{target}</code>
                      </span>
                      <time dateTime={it.created_at} title={formatTime(it.created_at)}>{ago(it.created_at)}</time>
                    </span>
                    <span className="request-meta">
                      <small>
                        {scNames && scNames.length > 0 && <>{activeScenarioBucket?.title || scNames[0]} · </>}
                        {it.agent_id ? `${it.agent_id} · ${it.actor_id}` : it.actor_id}
                        {!!it.required_routes?.length && <> · {it.required_routes.map(id => {
                          const record = it.routes?.find(v => v.route_id === id);
                          return record?.members ? members.slot(record) : id.startsWith('m.') ? cat('byMember') : legacyRoute(id);
                        }).join(' + ')}</>}
                      </small>
                      <LiveState state={it.state}/>
                    </span>
                    <Marks marks={marksOf(it,myId)}/>
                  </button>
                );
              })}
          </div>
          {totalRows > PAGE_SIZE && <div className="pager">
            <button className="icon-button" title={c.previous} disabled={busy || offset===0} onClick={() => {choose('');setOffset(offset-PAGE_SIZE);}}><ChevronLeft size={15}/></button>
            {offset+1} – {Math.min(offset+PAGE_SIZE,totalRows)} / {totalRows}
            <button className="icon-button" title={c.next} disabled={busy || offset+PAGE_SIZE>=totalRows} onClick={() => {choose('');setOffset(offset+PAGE_SIZE);}}><ChevronRight size={15}/></button>
          </div>}
          <div role="separator" className="grip" tabIndex={0} aria-label={c.resize} aria-orientation="vertical" aria-valuemin={340} aria-valuemax={420} aria-valuenow={width}
            onPointerDown={e => e.currentTarget.setPointerCapture(e.pointerId)}
            onPointerMove={e => {if(e.currentTarget.hasPointerCapture(e.pointerId)) resize(e.clientX - (listPane.current?.getBoundingClientRect().left || 0));}}
            onKeyDown={e => {if (e.key==='ArrowLeft' || e.key==='ArrowRight') {e.preventDefault();resize(width+(e.key==='ArrowLeft'?-10:10));}}}/>
        </section>
        <article className="request-detail" key={selectedId}>
          <button className="back btn-link" disabled={busy} onClick={() => choose('')}><ArrowLeft size={15}/> {c.back}</button>
          {!intent ? !nothing && <div className="empty"><Art name="tray" className="mb-3 h-8 w-8"/>{detailLoading ? '…' : B.selectPrompt}</div> : <>
            <div className="detail-scroll">
              <div className="detail-body">
                {/* STEP 1: Scenario Context + Business Action Title + Core Reason */}
                <section className="sm:pr-8">
                  <div className="mb-1.5 flex flex-wrap items-center gap-2 text-xs">
                    {intentScenarios?.map((sc) => (
                      <Link
                        key={sc}
                        to="/scenarios"
                        className="inline-flex items-center rounded-[4px] border border-border bg-[#fafafa] px-2 py-0.5 font-medium text-slate-700 hover:border-slate-400 hover:text-slate-900"
                      >
                        {sc}
                      </Link>
                    ))}
                    <Link
                      to={'/actions/' + encodeURIComponent(intent.tool_name)}
                      className="inline-flex items-center gap-1 text-slate-500 hover:text-slate-900 hover:underline"
                    >
                      <span>{GX.actionDefLink}</span>
                      <code className="font-mono text-[11px]">{intent.tool_name}</code>
                      <span>↗</span>
                    </Link>
                  </div>

                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                    <h2 className="text-xl font-semibold tracking-[-0.025em] text-slate-900">
                      {actionTitle(intent.tool_name)}{total && <span className="whitespace-nowrap font-mono"> {total}</span>}
                    </h2>
                    <LiveState state={intent.state} />
                  </div>

                  <dl className="mt-2 flex flex-wrap gap-x-6 gap-y-1 text-xs">
                    {([
                      ...(intent.action ? [[targetType(intent.action.target.type), intent.action.target.id]] : []),
                      [
                        ui.who,
                        intent.agent_id
                          ? `${intent.actor_id} (${fill(GX.viaAgent, { agent: intent.agent_id })})`
                          : intent.actor_id,
                      ],
                      [ui.requestedAt, formatTime(intent.created_at)],
                      ...(pending || review ? [[ui.deadline, formatTime(intent.expires_at)]] : []),
                    ] as [string, string][]).map(([name, value]) => (
                      <div key={name} className="flex items-baseline gap-2">
                        <dt className="shrink-0 text-slate-500">{name}</dt>
                        <dd className="font-mono font-medium text-slate-900">{value}</dd>
                      </div>
                    ))}
                  </dl>

                  {pending && intent.escalated_at && (
                    <Note kind="warn" className="mt-3">
                      <strong className="font-semibold">{I.overdue}</strong>{' '}
                      {fill(I.overdueHint, { time: formatTime(intent.escalated_at) })}
                    </Note>
                  )}

                  {reasonCode && (
                    <p
                      className={`mt-3 flex items-start gap-2.5 rounded-[5px] border border-border border-l-2 bg-[#fafafa] px-3.5 py-2.5 text-sm text-slate-800 ${
                        pending ? 'border-l-[#d97706]' : review ? 'border-l-[#7c3aed]' : 'border-l-slate-900'
                      }`}
                      title={reasonCode}
                    >
                      <CircleAlert
                        className={`mt-0.5 h-4 w-4 shrink-0 ${
                          pending ? 'text-[#d97706]' : review ? 'text-[#7c3aed]' : 'text-slate-600'
                        }`}
                        aria-hidden="true"
                      />
                      <span>
                        <strong className="mr-2.5 font-semibold text-slate-900">
                          {pending ? ui.whyApproval : review ? ui.whyHeld : ui.whyResult}
                        </strong>
                        {reasonWord(reasonCode)}
                      </span>
                    </p>
                  )}
                </section>

                {unknownState && <Note kind="warn">{cat('waitOutcome')}</Note>}
                {decision && <div className="flex items-center gap-2 text-xs">{t.watches.colBusinessDecision} <StatusBadge value={decision}/></div>}
                {byTool.get(intent.tool_name)?.origin === 'local_gate' && <Note kind="warn">{cat('receiptOnly')}</Note>}
                {!!detail?.alerts?.length && <div className="flex flex-wrap items-center gap-2 text-xs">
                  {cat('notify')} · {detail.alerts.map(a => <AlertDeliveryBadge key={a.alert_id} status={a.notify_status}/>)}
                </div>}
                {byTool.get(intent.tool_name)?.loaded && <RecordRule it={intent} key={intent.action_id}/>}

                {/* STEP 2: Side-by-Side Comparison: What's Requested vs What System Verified */}
                <div className="grid gap-3 lg:grid-cols-2">
                  <section className="info-panel flex flex-col justify-between">
                    <div>
                      <h3>
                        <FileText size={15} />
                        <span>{GX.requestedCardTitle}</span>
                      </h3>
                      {intent.action?.arguments && Object.keys(intent.action.arguments).length > 0 ? (
                        <Values wide data={intent.action.arguments} />
                      ) : (
                        <p className="text-xs text-slate-500">{GX.noParamsSubmitted}</p>
                      )}
                    </div>
                    {claims && (
                      <div className="mt-3 border-t border-border pt-2.5">
                        <p className="text-xs font-semibold text-slate-800">
                          {ui.claim}
                          <span className="ml-2 font-normal text-slate-500">{ui.claimHint}</span>
                        </p>
                        {intent.action?.intent_summary && (
                          <p className="mt-1 text-sm text-slate-900">{intent.action.intent_summary}</p>
                        )}
                        {!!intent.action?.evidence_refs?.length && (
                          <p className="mt-1 font-mono text-xs text-slate-600">
                            {ui.evidence}: {intent.action.evidence_refs.join(', ')}
                          </p>
                        )}
                      </div>
                    )}
                  </section>

                  <section className="info-panel">
                    <h3>
                      <Database size={15} />
                      <span>{GX.verifiedCardTitle}</span>
                      {intent.fact_source_version && <code title={c.source}>{intent.fact_source_version}</code>}
                    </h3>
                    {intent.fact_snapshot && Object.keys(intent.fact_snapshot).length > 0 ? (
                      <Values wide data={intent.fact_snapshot} />
                    ) : (
                      <p className="text-xs text-slate-500">{GX.noFactsRecorded}</p>
                    )}
                  </section>
                </div>

                {/* STEP 3: Matched Rules (Human-Readable First) & Approval Progress */}
                <section className="info-panel space-y-3">
                  <h3>
                    <ListChecks size={16} />
                    <span>{GX.checksAndProgressTitle}</span>
                    <Link
                      title={intent.policy_version}
                      to={'/policies?tool=' + encodeURIComponent(intent.tool_name)}
                    >
                      {GX.openPolicyRules} ↗
                    </Link>
                  </h3>

                  {matched.length > 0 ? (
                    <div className="divide-y divide-border rounded-[5px] border border-border bg-[#fafafa]">
                      {matched.map((hit, i) => {
                        const main = !!primary && hit.reason_code === primary;
                        return (
                          <div
                            key={hit.rule_id + i}
                            className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs"
                          >
                            <div className="flex min-w-0 flex-wrap items-center gap-2">
                              {primary && hit.reason_code && (
                                <span
                                  className={`rounded-[4px] border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                                    main
                                      ? 'border-slate-900 bg-slate-900 text-white'
                                      : 'border-border bg-white text-slate-600'
                                  }`}
                                >
                                  {main ? c.primary : c.other}
                                </span>
                              )}
                              <span className="font-medium text-slate-900">
                                {hit.reason_code ? reasonWord(hit.reason_code) : hit.rule_id}
                              </span>
                              <code className="font-mono text-[11px] text-slate-500">{hit.rule_id}</code>
                            </div>
                            {hit.decision && <StatusBadge value={hit.decision} />}
                          </div>
                        );
                      })}
                    </div>
                  ) : (
                    <p className="text-xs text-slate-500">
                      {decisionReason ? reasonWord(decisionReason) : c.noData}
                    </p>
                  )}

                  <ActionChecks detail={detail!} />

                  {intent.required_routes.length > 0 && (
                    <div className="space-y-2 border-t border-border pt-3">
                      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-600">
                        <span className="font-semibold text-slate-800">{ui.whoApproves}</span>
                        <span>
                          {fill(ui.progress, { done: grantedSet.size, all: intent.required_routes.length })}
                          {round > 1 && ` · ${fill(t.execution.round, { n: round })}`}
                        </span>
                      </div>
                      <ul className="flex flex-wrap gap-2">
                        {intent.required_routes.map((route) => {
                          const grant = grants.find((g) => g.route_id === route);
                          const view =
                            routes.find((r) => r.route_id === route) || {
                              route_id: route,
                              status: grant ? ('granted' as const) : ('open' as const),
                              granted_by: grant?.approved_by,
                              granted_on_behalf_of: grant?.on_behalf_of,
                              may_approve: false,
                              may_reassign: false,
                            };
                          const handed = detail!.reassignments?.find(
                            (r) => r.route_id === route && r.round === round,
                          );
                          return (
                            <li
                              key={route}
                              title={route}
                              className="flex flex-wrap items-center gap-x-2.5 gap-y-1 rounded-[5px] border border-border bg-[#fafafa] px-3 py-1.5 text-xs"
                            >
                              {grant ? (
                                <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-[#16a34a]" aria-hidden="true" />
                              ) : (
                                <Hourglass className="h-3.5 w-3.5 shrink-0 text-accent-600" aria-hidden="true" />
                              )}
                              <span className="min-w-0">
                                <span className="font-semibold text-slate-900">{routeWord(route)}</span>
                                {routeDisallowsSelf(route) && (
                                  <span className="ml-2 text-xs text-slate-500">{B.noSelfApproval}</span>
                                )}
                              </span>
                              {view.waiting_previous ? (
                                <span className="text-slate-500">{cat('waitStep')}</span>
                              ) : (
                                <RouteState route={view} handed={handed} />
                              )}
                            </li>
                          );
                        })}
                      </ul>
                    </div>
                  )}

                  {busy && (
                    <p role="status" className="flex items-center gap-2 text-slate-600">
                      <RefreshCw className="h-4 w-4 motion-safe:animate-spin" aria-hidden="true" />
                      {t.execution.working}
                    </p>
                  )}
                  {pending && earlierGrants.length > 0 && (
                    <p className="text-xs text-slate-600">
                      {earlierGrants.some((g) => g.policy_version !== intent.policy_version)
                        ? t.execution.roundHintPolicy
                        : t.execution.roundHint}
                    </p>
                  )}
                  {earlierGrants.length > 0 && (
                    <p className="text-xs text-slate-600">
                      {t.execution.earlierGrants}{' '}
                      {earlierGrants
                        .map(
                          (g) =>
                            `${routeWord(g.route_id)} (${
                              g.on_behalf_of
                                ? fill(I.grantedFor, { person: g.approved_by, other: g.on_behalf_of })
                                : g.approved_by
                            }, ${fill(t.execution.round, { n: g.round || 1 })})`,
                        )
                        .join(' · ')}
                    </p>
                  )}
                  <ReevaluationNote events={timeline?.data?.events || []} intent={intent} />
                  {waitsForPolicy && (
                    <Note kind="warn">
                      <p>{B.policyChangedPending}</p>
                      <PollNote status={reevaluation.status} onRefresh={reevaluation.resume} />
                    </Note>
                  )}
                  <RunningNote detail={detail!} status={polling.status} onRefresh={polling.resume} />
                  {isFinal(intent.state) && (
                    <div className="flex items-center gap-3 border-t border-border pt-3 text-sm text-slate-700">
                      <Art name={stateArt(intent.state)} className="hidden h-9 w-9 shrink-0 sm:inline-grid" />
                      <div className="space-y-1">
                        <StatusBadge value={intent.state} />
                        {failure && <p>{failure}</p>}
                        <ResolutionNote detail={detail!} />
                      </div>
                    </div>
                  )}
                  {review && <Note kind="warn">{failure && failure + ' '}{B.quarantineBanner}</Note>}
                  {unknownState && (
                    <>
                      <Note kind="warn">{failure && failure + ' '}{B.unknownBanner}</Note>
                      <ReconcileNote detail={detail!} status={polling.status} onRefresh={polling.resume} />
                    </>
                  )}
                </section>
              </div>

              {/* STEP 4: Supporting Records (Important First; Previews & Raw JSON Collapsed) */}
              <aside className="detail-records">
                {intent.state === 'SUCCEEDED' && intent.result && (
                  <Section title={c.executionResult} open>
                    <pre className="max-h-64 overflow-auto text-xs">{JSON.stringify(intent.result, null, 2)}</pre>
                  </Section>
                )}

                {detail?.alerts_unavailable && <Note kind="warn">{t.watches.alertsUnavailable}</Note>}
                {!!detail?.alerts?.length && (
                  <Section title={fill(t.watches.intentAlertsSection, { count: detail.alerts.length })} open>
                    <div className="space-y-2">
                      {detail.alerts.map((al) => (
                        <div key={al.alert_id} className="rounded-[5px] border border-border bg-[#fafafa] px-3 py-2 text-xs">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex flex-wrap items-center gap-2">
                              <WatchSeverityBadge severity={al.severity} />
                              <span className="font-semibold text-slate-900">{al.watch_name}</span>
                              <code className="font-mono text-[11px] text-slate-500">{al.watch_id}</code>
                            </div>
                            <AlertDeliveryBadge status={al.notify_status} />
                          </div>
                          {!!al.matched_fields?.length && (
                            <div className="mt-1.5 flex flex-wrap items-center gap-1.5 font-mono text-[11px] text-slate-600">
                              <span className="text-slate-500">{t.watches.matchedFields}:</span>
                              {al.matched_fields.map((f) => (
                                <code key={f} className="rounded-[3px] border border-border bg-white px-1.5 py-0.5">{f}</code>
                              ))}
                            </div>
                          )}
                          {!!al.deliveries?.length && (
                            <div className="mt-1.5 flex flex-wrap gap-1.5">
                              {al.deliveries.map((d) => (
                                <span key={d.channel_id} className="inline-flex items-center gap-1.5 rounded-[4px] border border-border bg-white px-2 py-0.5 font-mono text-[11px] text-slate-700">
                                  <span>#{d.channel_id}</span>
                                  <AlertDeliveryBadge status={d.status} />
                                </span>
                              ))}
                            </div>
                          )}
                        </div>
                      ))}
                      <Link className="btn-link text-xs" to={'/alerts?action_id=' + encodeURIComponent(intent.action_id)}>
                        {t.watches.alertsTitle} ↗
                      </Link>
                    </div>
                  </Section>
                )}

                <ActionRecord detail={detail!} timeline={timeline} />

                <div className="px-1">
                  <Link className="btn-link text-xs" to={'/audit?action_id=' + encodeURIComponent(intent.action_id)}>
                    {B.viewAuditTrail} ↗
                  </Link>
                </div>

                {previewCount > 0 && (
                  <Section title={fill(GX.notificationPreviewsSection, { n: previewCount })}>
                    <div className="space-y-3">
                      {detail?.notification_previews?.map((group) => (
                        <NotificationPreviewCard key={group.channel_id} groups={[group]} />
                      ))}
                      {detail?.watch_notification_previews?.map((group) => (
                        <NotificationPreviewCard
                          key={'watch-' + group.channel_id}
                          title={t.watches.watchPreviewTitle}
                          groups={[group]}
                        />
                      ))}
                    </div>
                  </Section>
                )}

                <Section title={ui.technical}>
                  <dl className="grid gap-x-10 gap-y-2 md:grid-cols-2">
                    {([
                      [ui.actionId, <CopyHash value={intent.action_id} length={24} />],
                      [ui.toolName, intent.tool_name],
                      [ui.stateCode, `${intent.state} · v${intent.version}`],
                      [ui.whyResult, reasonCode || '—'],
                      [ui.rules, matched.map((hit) => hit.rule_id).join(', ') || '—'],
                      ['tenant_id', intent.tenant_id],
                      ['subject_id', intent.subject_id || '—'],
                      ['policy_version', <CopyHash value={intent.policy_version} />],
                      ['source_version', intent.fact_source_version || '—'],
                      ['snapshot_hash', <CopyHash value={intent.fact_snapshot_hash} />],
                      ['action_hash', <CopyHash value={intent.action_hash} />],
                      ...(evalResult?.notify_channels?.length ? [[ui.notifies, evalResult.notify_channels.join(', ')]] : []),
                      ...(intent.manual_resolve_evidence_ref ? [['evidence_ref', intent.manual_resolve_evidence_ref]] : []),
                    ] as [string, React.ReactNode][]).map(([name, value]) => (
                      <div key={name} className="flex items-baseline justify-between gap-3 border-b border-slate-100 py-1.5">
                        <dt className="shrink-0 text-slate-500">{name}</dt>
                        <dd className="min-w-0 text-right font-mono text-xs text-slate-800">{value}</dd>
                      </div>
                    ))}
                  </dl>
                  <div className="mt-3 grid gap-3 md:grid-cols-2">
                    {([[ui.rawRequest, intent.action?.arguments], [ui.rawFacts, intent.fact_snapshot]] as const).map(
                      ([name, value]) =>
                        value && (
                          <div key={name} className="min-w-0">
                            <p className="font-mono text-xs text-slate-500">{name}</p>
                            <pre className="mt-1.5 max-h-56 overflow-auto rounded-[5px] border border-border bg-[#f4f4f5] p-3.5 font-mono text-xs text-slate-800">
                              {JSON.stringify(value, null, 2)}
                            </pre>
                          </div>
                        ),
                    )}
                  </div>
                </Section>
              </aside>
            </div>

            {/* UNIFIED BOTTOM DISPOSITION BAR (All Decisions, HandOver, & Role Hints in One Place) */}
            {showDisposition && (
              <section aria-label={ui.decide} className="disposition space-y-2.5">
                {/* Status / Obstacles / Demo Role Switcher Row */}
                {(selfApprovalBlocked || sameApprover || ownAction || missing || elsewhere.length > 0 || way?.delegation || suggestions.length > 0) && (
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="min-w-0 flex-1 space-y-1 text-slate-700">
                      {selfApprovalBlocked && <p className="font-medium text-amber-900">{B.selfApprovalDisabled}</p>}
                      {sameApprover && <p className="font-medium text-amber-900">{t.errors.SAME_APPROVER_FORBIDDEN}</p>}
                      {ownAction && <p className="font-medium text-amber-900">{t.errors.SELF_REVIEW_FORBIDDEN}</p>}
                      {elsewhere.map((r) => (
                        <p key={r.route_id}>{fill(I.assigned, { person: r.assigned_to!, route: routeWord(r.route_id) })}</p>
                      ))}
                      {missing && !selfApprovalBlocked && !elsewhere.length && (
                        <p className="text-slate-600">
                          {pending
                            ? B.awaitingPrefix +
                              ' ' +
                              remaining
                                .filter((id) => !routes.find((v) => v.route_id === id)?.waiting_previous)
                                .map(routeWord)
                                .join(' + ')
                            : review
                              ? B.quarantineRoleNote
                              : B.unknownRoleNote}
                        </p>
                      )}
                      {way?.delegation && (
                        <p className="text-slate-600">
                          {fill(I.behalfHint, { person: way.delegation.delegator, time: formatTime(way.delegation.ends_at) })}
                        </p>
                      )}
                    </div>

                    {suggestions.length > 0 && (
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-slate-500">{GX.demoSwitchHint}</span>
                        {suggestions.map((id) => (
                          <button
                            key={id}
                            type="button"
                            className="btn-quiet !min-h-[1.875rem] !px-2.5 !py-1 text-xs"
                            disabled={actionDisabled}
                            onClick={() => {
                              if (selected.current !== intent.action_id || actionDisabled) return;
                              setSearchParams(
                                { view: pending ? 'actionable_by_me' : tab, action_id: intent.action_id },
                                { replace: true },
                              );
                              void switchDemoRole(id, meta?.demo_workspace);
                            }}
                          >
                            {fill(cat('previewAs'), { name: members.name(id) })}
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                )}

                {pending && (may('approve') || may('reject') || (may('reassign') && reassignableRoutes.length > 0)) && (
                  <div className="space-y-2.5">
                    {(may('approve') || may('reject')) && (
                      <div className="approval-form">
                        {(ways.length > 1 || (ways.length === 1 && !way)) && (
                          <div className="route-select">
                            <label className="label" htmlFor="way">{ui.approveAs}</label>
                            <select id="way" value={way?.key || ''} onChange={(e) => setWayKey(e.target.value)} className="input">
                              {!way && <option value="">{I.choose}</option>}
                              {ways.map((w) => (
                                <option key={w.key} value={w.key}>
                                  {ways.some((o) => o.delegation) ? wayLabel(w) : routeWord(w.route)}
                                </option>
                              ))}
                            </select>
                          </div>
                        )}
                        <div className="approval-comment">
                          <label className="label" htmlFor="comment">{B.commentLabel}</label>
                          <input
                            id="comment"
                            value={reason}
                            onChange={(e) => setReason(e.target.value)}
                            placeholder={B.commentPlaceholder}
                            className="input"
                          />
                        </div>
                        {may('approve') && (
                          <button
                            type="button"
                            disabled={actionDisabled || waitsForPolicy || !way}
                            onClick={() =>
                              void runAction(async () => {
                                const res = await api.approve(token, intent, approvalBy(way!, reason));
                                return {
                                  intent: res.intent,
                                  text: `${routeWord(way!.route)} ${B.routeApprovedMid} ${stateWord(res.intent.state)}`,
                                };
                              })
                            }
                            className="btn-approve"
                          >
                            <span className="truncate">
                              {way?.delegation ? fill(I.approveFor, { person: way.delegation.delegator }) : B.approveBtn}
                            </span>
                          </button>
                        )}
                        {may('reject') && (
                          <button
                            type="button"
                            disabled={
                              actionDisabled ||
                              (!managing &&
                                !intent.required_routes.some(canApproveRoute) &&
                                !rejectWith(detail!, canApproveRoute)) ||
                              !reason.trim()
                            }
                            onClick={() =>
                              void runAction(async (aid) => {
                                const res = await api.reject(
                                  token,
                                  aid,
                                  reason.trim(),
                                  managing ? undefined : rejectWith(detail!, canApproveRoute),
                                );
                                return { intent: res.intent, text: B.intentRejected };
                              })
                            }
                            className="btn-danger"
                          >
                            <span>{B.rejectBtn}</span>
                          </button>
                        )}
                      </div>
                    )}

                    {may('reassign') && reassignableRoutes.length > 0 && (
                      <div>
                        <button
                          type="button"
                          onClick={() => setHandOverOpen((v) => !v)}
                          className="btn-link inline-flex items-center gap-1.5 text-xs"
                        >
                          <UserRoundCheck size={13} aria-hidden="true" />
                          <span>{handOverOpen ? GX.handOverClose : GX.handOverToggle}</span>
                        </button>
                        {handOverOpen && (
                          <div className="mt-2">
                            <HandOver
                              key={`${intent.action_id}|${round}|${reassignableRoutes.map((r) => r.route_id + r.assigned_to).join()}`}
                              intent={intent}
                              routes={reassignableRoutes}
                              disabled={actionDisabled}
                              bare
                              onSend={(body) =>
                                void runAction(async () => {
                                  const res = await api.reassign(token, intent, body);
                                  const to = {
                                    person: res.reassignment.assigned_to,
                                    route: routeWord(res.reassignment.route_id),
                                  };
                                  const text = fill(people.handOver.done, to);
                                  return res.verified
                                    ? { intent: res.intent, text }
                                    : {
                                        intent: res.intent,
                                        kind: 'warn',
                                        text: `${text} ${fill(people.handOver.unverified, to)}`,
                                      };
                                })
                              }
                            />
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                )}

                {review && (may('release_quarantine') || may('close_quarantine')) && (
                  <div className="flex flex-wrap items-end gap-3">
                    <div className="min-w-[15rem] flex-[1_1_100%] md:flex-1">
                      <label className="label">{B.reviewReasonLabel}</label>
                      <input
                        value={reason}
                        onChange={(e) => setReason(e.target.value)}
                        placeholder={B.reviewReasonPlaceholder}
                        className="input"
                      />
                    </div>
                    <div className="flex flex-wrap gap-2">
                      {may('release_quarantine') && (
                        <button
                          type="button"
                          disabled={actionDisabled || !!missing || !may('release_quarantine') || !reason.trim()}
                          onClick={() =>
                            void runAction(async () => {
                              const res = await api.releaseQuarantine(token, intent, {
                                mode: 'recheck',
                                reason: reason.trim(),
                              });
                              return { intent: res.intent, text: `${B.releasedRechecked} ${stateWord(res.intent.state)}` };
                            })
                          }
                          className="btn-approve"
                        >
                          <span>{B.releaseRecheckBtn}</span>
                        </button>
                      )}
                      {may('close_quarantine') && (
                        <button
                          type="button"
                          disabled={actionDisabled || !!missing || !may('close_quarantine') || !reason.trim()}
                          onClick={() =>
                            void runAction(async () => {
                              const res = await api.releaseQuarantine(token, intent, {
                                mode: 'reject',
                                reason: reason.trim(),
                              });
                              return { intent: res.intent, text: B.quarantineRejected };
                            })
                          }
                          className="btn-danger"
                        >
                          <span>{B.rejectCloseBtn}</span>
                        </button>
                      )}
                    </div>
                  </div>
                )}

                {unknownState && may('resolve_unknown') && (
                  <>
                    <fieldset disabled={actionDisabled || !!missing || !may('resolve_unknown') || confirming}>
                      <legend className="label">{B.resolveQuestion}</legend>
                      <div className="mt-1.5 grid gap-3 xl:grid-cols-3">
                        {RESOLUTIONS.filter((value) => value !== 'NOT_APPLIED' || may('resolve_not_applied')).map(
                          (value) => (
                            <label
                              key={value}
                              className={`flex cursor-pointer items-start gap-2.5 px-3 py-2.5 text-sm ${
                                outcome === value ? 'pick-on' : 'pick'
                              }`}
                            >
                              <input
                                type="radio"
                                name="outcome"
                                value={value}
                                checked={outcome === value}
                                onChange={() => setOutcome(value)}
                                className="mt-0.5 accent-accent-600"
                              />
                              <span>
                                <span className="font-semibold text-slate-900">{B.resolveOptions[value].title}</span>
                                <span className="block text-xs text-slate-600">{B.resolveOptions[value].text}</span>
                                {value === 'NOT_APPLIED' && liveUntil && liveUntil > Date.now() && (
                                  <span className="block text-xs font-medium text-amber-900">
                                    {fill(B.resolveNotYet, { time: formatTime(new Date(liveUntil).toISOString()) })}
                                  </span>
                                )}
                              </span>
                            </label>
                          ),
                        )}
                      </div>
                    </fieldset>
                    <div className="grid items-end gap-3 xl:grid-cols-[1fr_1fr_auto]">
                      <div>
                        <label className="label">{B.evidenceRefLabel}</label>
                        <input
                          value={evidenceRef}
                          onChange={(e) => setEvidenceRef(e.target.value)}
                          placeholder={B.evidenceRefPlaceholder}
                          className="input"
                        />
                      </div>
                      <div>
                        <label className="label">{B.reconciliationNoteLabel}</label>
                        <input
                          value={reason}
                          onChange={(e) => setReason(e.target.value)}
                          placeholder={B.reconciliationNotePlaceholder}
                          className="input"
                        />
                      </div>
                      {!(confirming && outcome) && (
                        <button
                          type="button"
                          disabled={
                            actionDisabled ||
                            !!missing ||
                            !may('resolve_unknown') ||
                            !outcome ||
                            !reason.trim() ||
                            !evidenceRef.trim()
                          }
                          onClick={() => setConfirming(true)}
                          className="btn-primary"
                        >
                          {B.resolveContinue}
                        </button>
                      )}
                    </div>
                    {confirming && outcome && (
                      <div
                        role="group"
                        aria-label={B.confirmIrreversible}
                        tabIndex={-1}
                        ref={focusOnMount}
                        className="flex flex-wrap items-center gap-2.5 rounded-[5px] border border-border border-l-2 border-l-[#dc2626] bg-[#fafafa] px-4 py-2.5 text-sm"
                      >
                        <span className="font-medium text-slate-900">
                          {B.confirmIrreversible} {B.resolveOptions[outcome].title}
                        </span>
                        <button
                          type="button"
                          disabled={actionDisabled || !managing || !reason.trim() || !evidenceRef.trim()}
                          onClick={() =>
                            void runAction(async (aid) => {
                              const { intent: after } = await api.resolveUnknown(token, aid, {
                                outcome,
                                reason: reason.trim(),
                                evidence_ref: evidenceRef.trim(),
                              });
                              return { intent: after, text: `${B.unknownReconciled} ${stateWord(after.state)}` };
                            })
                          }
                          className="btn-primary"
                        >
                          {B.confirmBtn}
                        </button>
                        <button type="button" onClick={() => setConfirming(false)} className="btn-quiet">
                          {t.common.cancel}
                        </button>
                      </div>
                    )}
                  </>
                )}
              </section>
            )}
          </>}
        </article>
      </div>
    </div>
  );
}
