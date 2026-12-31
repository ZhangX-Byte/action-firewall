import { Suspense, useCallback, useEffect, useRef, useState } from 'react';
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import { Blocks, Bell, ChevronDown, FileClock, House, Inbox, LogOut, PanelLeft, SlidersHorizontal, Settings, UserCheck } from 'lucide-react';
import { useAuth } from '../AuthContext';
import { fill, LangToggle, useI18n } from '../i18n';
import { useCatalog } from '../i18n/catalog';
import { useGovernance } from '../i18n/governance';
import { api } from '../api';
import { Accounts } from './Accounts';
import { DemoBar } from './DemoBar';
import { BrandMark } from './art';
import { Note } from './ui';
import { returnFromTeam, visitingTeam } from '../workspace';
import { useWorkspaceText } from '../i18n/workspace';

export type RecordsMemory = { search?: string; offset?: number; scroll?: number; params?: string };

export function Layout() {
  const { token, meta, switchDemoRole, logout, error } = useAuth();
  const catalog = useCatalog();
  const w = useWorkspaceText();
  const [stale, setStale] = useState(false);
  const { t, roleLabel, workspaceFull } = useI18n();
  const { delegationUx: G, overview } = useGovernance();
  const c = t.console;
  const navigate = useNavigate();
  const { pathname } = useLocation();
  const [compact, setCompact] = useState(false);
  const [mobile, setMobile] = useState(false);
  const [menu, setMenu] = useState(false);
  const [revision, setRevision] = useState(0);
  const records = useRef<RecordsMemory>({});
  const [badge, setBadge] = useState<number>();
  const [alertBadge, setAlertBadge] = useState<number>();
  const account = useRef<HTMLDivElement>(null);
  const serial = useRef(0);
  const refreshBadge = useCallback(() => {
    const seq = ++serial.current;
    api.queueCounts(token).then(result => {
      if (seq === serial.current) { setBadge(result.actionable_by_me); setStale(false); }
    }, () => { if (seq === serial.current) { setBadge(undefined); setStale(true); } });
    api.alertCounts(token).then(counts => {
      if (seq === serial.current) setAlertBadge(counts.unread_high_critical > 0 ? counts.unread_high_critical : undefined);
    }, () => { if (seq === serial.current) setAlertBadge(undefined); });
  }, [token]);
  useEffect(() => {
    refreshBadge();
    const timer = setInterval(() => { if (!document.hidden) refreshBadge(); }, 15000);
    window.addEventListener('focus', refreshBadge);
    const offline = () => { ++serial.current; setStale(true); };
    window.addEventListener('offline', offline);
    window.addEventListener('online', refreshBadge);
    return () => {
      ++serial.current; clearInterval(timer); window.removeEventListener('focus', refreshBadge);
      window.removeEventListener('offline', offline); window.removeEventListener('online', refreshBadge);
    };
  }, [refreshBadge, revision, pathname]);
  useEffect(() => {
    const close = (e: PointerEvent) => { if (!account.current?.contains(e.target as Node)) setMenu(false); };
    const key = (e: KeyboardEvent) => { if (e.key === 'Escape') {setMenu(false); setMobile(false);} };
    document.addEventListener('pointerdown', close);
    document.addEventListener('keydown', key);
    return () => {document.removeEventListener('pointerdown', close); document.removeEventListener('keydown', key);};
  }, []);
  if (!meta) return null;
  const { approver, demo_mode: demo } = meta;
  const identity = demo ? roleLabel(approver.approver_id, approver.approver_id) : approver.approver_id;
  const sections = [
    { title: c.workspace, links: [['/records', c.records, FileClock], ['/alerts', c.alerts, Bell], ['/inbox', c.mine, Inbox], ['/overview', t.nav.overview, House]] },
    {
      title: catalog('business'),
      links: [
        ['/actions', c.actions, Blocks],
        ['/policies', c.policies, SlidersHorizontal],
        ['/members', catalog('settings'), Settings],
      ],
    },
  ] as const;

  return <div className={['console-shell', compact && 'compact', mobile && 'nav-open', demo && 'with-demo'].filter(Boolean).join(' ')}>
    <header className="topbar">
      <button className="icon-button" title={c.menu} aria-label={c.menu} onClick={() => matchMedia('(max-width: 900px)').matches ? setMobile(!mobile) : setCompact(!compact)}><PanelLeft size={17}/></button>
      <div className="brand"><BrandMark className="h-5 w-5"/><span>{t.common.brand}</span></div>
      <span className="workspace" title={approver.tenant_id}>{demo ? workspaceFull(meta.demo_workspace || '', approver.tenant_id) : `${w('team')} · ${approver.tenant_id}`}</span>
      {meta.shadow_mode && <span title={t.common.shadowBadgeTitle} className="shadow-flag">{t.common.shadowBadge}</span>}
      <div className="ml-auto"><LangToggle /></div>
      <div ref={account} className="relative min-w-0">
        <button type="button" className="account" aria-expanded={menu} aria-label={c.account + ' · ' + identity} onClick={() => setMenu(!menu)}>
          <span className="initials">{approver.approver_id.replace(/^user_/, '').slice(0,2).toUpperCase()}</span>
          <span className="truncate">{identity}</span><ChevronDown size={14}/>
        </button>
        {menu && <div className="account-menu">
          <div className="break-all px-3 py-2"><b>{approver.approver_id}</b><small>{approver.tenant_id}</small>
            {!demo && <small>{approver.issuer ? 'OIDC · ' + approver.issuer : t.login.tokenLabel}</small>}
            {!demo && <small>{location.origin}</small>}
          </div>
          <button
            type="button"
            className="flex w-full items-center gap-2.5 rounded-[5px] border-t border-border px-3 py-2 text-left text-[13px] font-medium text-slate-800 hover:bg-[#f4f4f5]"
            onClick={() => {
              setMenu(false);
              navigate('/delegations');
            }}
          >
            <UserCheck size={15} className="shrink-0 text-slate-500" aria-hidden="true" />
            <span className="min-w-0">
              <span className="block">{G.accountDelegationsLink}</span>
              <small>{G.accountDelegationsHint}</small>
            </span>
          </button>
          {demo && <Accounts onSelect={(id, workspace) => {
            setMenu(false);
            if (workspace !== meta.demo_workspace) navigate('/inbox', {replace:true});
            void switchDemoRole(id,workspace);
          }}/>}
          {!demo && visitingTeam() && <button className="signout" onClick={() => {
            navigate('/actions', {replace:true});
            logout();
          }}><UserCheck size={15}/>{w('switchAccount')}</button>}
          <button className="signout" onClick={() => {
            navigate('/inbox', {replace:true});
            logout();
            if (!demo && visitingTeam()) returnFromTeam();
          }}><LogOut size={15}/>{!demo && visitingTeam() ? w('disconnect') : t.common.signOut}</button>
        </div>}
      </div>
    </header>
    {mobile && <button className="nav-shade" onClick={() => setMobile(false)} aria-label={c.close}/>}
    <nav aria-label={c.menu} className="rail">
      {sections.map(({title,links}) => <section key={title}><h2>{title}</h2>
        {links.map(([path, label, Icon]) => <NavLink className={({isActive}) => isActive || (path === '/members' && pathname === '/delegations') || (path === '/actions' && pathname === '/scenarios') || (path === '/records' && pathname === '/audit') ? 'active' : ''} title={label} aria-label={label} to={path === '/inbox' ? '/inbox?view=actionable_by_me' : path} key={path} onClick={event => {
          setMobile(false);
          if (path === '/records' && records.current.params && !event.metaKey && !event.ctrlKey) {
            event.preventDefault(); navigate('/records?' + records.current.params);
          }
        }}>
          <Icon strokeWidth={1.7} size={17}/><span>{label}</span>
          {path === '/inbox' && badge !== undefined && <b>{badge}</b>}
          {path === '/alerts' && alertBadge !== undefined && (
            <b title={overview.cardAlerts + ' · ' + fill(overview.cardAlertsHigh, { n: alertBadge })}>{alertBadge}</b>
          )}
        </NavLink>)}
      </section>)}
      <small className="mt-auto px-3 py-2 font-mono">v{meta.version}</small>
    </nav>
    <main className={'console-main' + (pathname === '/inbox' || pathname === '/records' ? ' has-inbox' : '')}>
      {error && <Note kind="err">{error}</Note>}
      {!demo && stale && <Note kind="warn">{w('offline')}</Note>}
      {['/members','/delegations'].includes(pathname) && <div className="mb-5 flex flex-wrap gap-3 border-b border-border text-sm">
        <NavLink className="pb-2 aria-[current=page]:border-b-2 aria-[current=page]:border-black" to="/members">{catalog('members')}</NavLink>
        <NavLink className="pb-2 aria-[current=page]:border-b-2 aria-[current=page]:border-black" to="/delegations">{c.delegations}</NavLink>
      </div>}
      <Suspense fallback={<p role="status" className="empty">{t.common.connecting}</p>}>
        <Outlet key={revision} context={{ refreshBadge, records }} />
      </Suspense>
    </main>
    {demo && <DemoBar onRefresh={() => { records.current = {}; setRevision(n => n+1); }}/>}
  </div>;
}
