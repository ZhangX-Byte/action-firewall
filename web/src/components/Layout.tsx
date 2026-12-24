import { Building2, ChevronDown, ClipboardCheck, Eye, FileClock, FlaskConical, House, LogOut, SlidersHorizontal, UserCheck, UserRound } from 'lucide-react';
import { useEffect, useRef } from 'react';
import { NavLink, Outlet, useLocation } from 'react-router-dom';
import { isLive } from '../live';
import { useAuth } from '../AuthContext';
import { LangToggle, useI18n } from '../i18n';
import { usePeople } from '../i18n/people';
import { useWords } from '../i18n/words';
import { Art } from './art';
import { Account } from './People';

function Picker({ icon: Icon, label, value, options, disabled, onChange }: {
  icon: typeof UserRound; label: string; value: string; options: [string, string][]; disabled: boolean; onChange: (id: string) => void;
}) {
  return (
    <label title={label} className="relative inline-flex min-w-0 items-center rounded-xl text-slate-800 hover:bg-slate-100">
      <Icon className="pointer-events-none absolute left-3 h-4 w-4 text-slate-500" aria-hidden="true" />
      <select
        aria-label={label}
        disabled={disabled}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="min-w-0 max-w-[11rem] [field-sizing:content] cursor-pointer appearance-none truncate rounded-xl bg-transparent py-2 pl-9 pr-8 text-sm font-semibold disabled:opacity-50 sm:max-w-[14rem]"
      >
        {options.map(([id, text]) => <option key={id} value={id}>{text}</option>)}
      </select>
      <ChevronDown className="pointer-events-none absolute right-2.5 h-4 w-4 text-slate-500" aria-hidden="true" />
    </label>
  );
}

export function Layout() {
  const { meta, switchDemoRole, switchDemoWorkspace, logout, loading, error } = useAuth();
  const { t, roleLabel, workspaceFull } = useI18n();
  const { ui } = useWords();
  const people = usePeople();
  const nav = useRef<HTMLElement>(null);
  const { pathname } = useLocation();
  // On a phone the menu is longer than the screen, and it alone says which page this is.
  useEffect(() => {
    const row = nav.current;
    const here = row?.querySelector<HTMLElement>('[aria-current=page]');
    if (row && here) row.scrollLeft = here.offsetLeft - row.offsetLeft - (row.clientWidth - here.offsetWidth) / 2;
  }, [pathname, meta]);

  const navItems = [
    { to: meta?.demo_mode ? '/overview' : '/', label: t.nav.overview, icon: House, end: true },
    { to: '/inbox', label: t.nav.inbox, icon: ClipboardCheck },
    { to: '/delegations', label: people.delegations.nav, icon: UserCheck },
    { to: '/policies', label: t.nav.policies, icon: SlidersHorizontal },
    { to: '/audit', label: t.nav.audit, icon: FileClock },
    ...(meta?.demo_mode ? [{ to: '/playground', label: t.nav.playground, icon: FlaskConical }] : []),
  ];
  const workspaces = meta?.demo_mode ? meta.demo_workspaces || [] : [];
  const roles = meta?.demo_mode ? meta.demo_roles || [] : [];

  return (
    <div className="flex min-h-screen flex-col">
      {/* One row on a wide screen, below that the pages have a row of their own. */}
      <header className="z-30 rounded-b-2xl bg-white shadow-panel sm:sticky sm:top-0">
        <div className="mx-auto flex max-w-[120rem] flex-wrap items-center gap-x-3 px-4 sm:px-6">
          <div className="flex h-14 items-center gap-2">
            <Art name="gate" className="h-9 w-9" />
            <span className="whitespace-nowrap text-base font-extrabold text-slate-900">{t.common.brand}</span>
          </div>
          <nav ref={nav} aria-label={ui.menu} className="menu no-scrollbar">
            {navItems.map(({ to, label, icon: Icon, end }) => (
              <NavLink
                key={to}
                to={to}
                end={end}
                className={({ isActive }) =>
                  `flex shrink-0 items-center gap-2 whitespace-nowrap rounded-lg px-3 py-1.5 text-sm font-semibold transition-colors ${
                    isActive ? 'bg-accent-100 text-accent-700' : 'text-slate-800 hover:bg-slate-100'
                  }`
                }
              >
                <Icon className="h-[1.125rem] w-[1.125rem] shrink-0" aria-hidden="true" />
                {label}
              </NavLink>
            ))}
          </nav>
          <div className="relative order-2 flex min-w-0 basis-full items-center gap-1 sm:order-1 sm:ml-auto sm:basis-auto">
            {meta?.shadow_mode && (
              <span title={t.common.shadowBadgeTitle} className="hidden items-center gap-1.5 whitespace-nowrap rounded-full bg-amber-100 px-3 py-1 text-xs font-semibold text-amber-900 md:inline-flex">
                <Eye className="h-4 w-4 shrink-0" aria-hidden="true" />{t.common.shadowBadge}
              </span>
            )}
            {workspaces.length > 1 && (
              <Picker icon={Building2} label={t.common.switchWorkspaceAria} disabled={loading}
                value={meta!.demo_workspace || workspaces[0].id}
                options={workspaces.map((ws) => [ws.id, workspaceFull(ws.id, ws.label)])}
                onChange={(id) => void switchDemoWorkspace(id)} />
            )}
            {roles.length > 0 ? (
              <Picker icon={UserRound} label={t.common.switchRoleAria} disabled={loading}
                value={meta!.approver.approver_id}
                options={roles.map((r) => [r.id, roleLabel(r.id, r.label)])}
                onChange={(id) => void switchDemoRole(id)} />
            ) : meta && <Account who={meta.approver} />}
          </div>
          <div className="order-1 ml-auto flex items-center gap-1 sm:order-2 sm:ml-0">
            <LangToggle />
            <button
              type="button"
              onClick={isLive ? () => location.assign('../') : logout}
              aria-label={isLive ? t.common.exitDemo : t.common.signOut}
              title={isLive ? t.common.exitDemo : t.common.signOut}
              className="rounded-xl p-2.5 text-slate-600 transition-colors hover:bg-slate-100 hover:text-slate-900"
            >
              <LogOut className="h-5 w-5" aria-hidden="true" />
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto w-full max-w-[120rem] flex-1 px-4 pb-3 pt-4 sm:px-6">
        {meta?.shadow_mode && <p className="mb-4 rounded-2xl bg-amber-100 px-5 py-3 font-semibold text-amber-900 md:hidden">{t.common.shadowBadge}</p>}
        {error && <p role="alert" className="mb-4 rounded-2xl bg-rose-50 px-5 py-3 text-rose-800">{error}</p>}
        <Outlet />
      </main>
      <footer className="mx-auto w-full max-w-[120rem] px-4 pb-3 text-xs text-slate-500 sm:px-6">
        {t.common.brand} v{meta?.version || '1.0.0'}
        {meta?.storage_mode === 'memory' && ` · ${isLive ? t.common.liveDemoTitle : t.common.inMemoryDemoTitle}`}
        {meta?.demo_mode && meta.storage_mode === 'mysql' && ` · ${t.playground.sharedData}`}
      </footer>
    </div>
  );
}
