import { Building2, ChevronDown, Eye, FileCode2, FlaskConical, Inbox, LayoutDashboard, LogOut, ScrollText, ShieldCheck, UserCheck, UserRound } from 'lucide-react';
import { NavLink, Outlet } from 'react-router-dom';
import { isLive } from '../live';
import { useAuth } from '../AuthContext';
import { LangToggle, useI18n } from '../i18n';
import { usePeople } from '../i18n/people';
import { useWords } from '../i18n/words';
import { Account } from './People';

function Picker({ icon: Icon, label, value, options, disabled, onChange }: {
  icon: typeof UserRound; label: string; value: string; options: [string, string][]; disabled: boolean; onChange: (id: string) => void;
}) {
  return (
    <label title={label} className="relative inline-flex min-w-0 items-center rounded-lg border border-slate-300 bg-white text-slate-800 hover:bg-slate-50">
      <Icon className="pointer-events-none absolute left-3 h-4 w-4 text-slate-500" aria-hidden="true" />
      <select
        aria-label={label}
        disabled={disabled}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="min-w-0 max-w-[11rem] cursor-pointer appearance-none truncate rounded-lg bg-transparent py-2 pl-9 pr-8 text-sm font-medium disabled:opacity-50 sm:max-w-[16rem]"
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

  const navItems = [
    { to: meta?.demo_mode ? '/overview' : '/', label: t.nav.overview, icon: LayoutDashboard, end: true },
    { to: '/inbox', label: t.nav.inbox, icon: Inbox },
    { to: '/delegations', label: people.delegations.nav, icon: UserCheck },
    { to: '/policies', label: t.nav.policies, icon: FileCode2 },
    { to: '/audit', label: t.nav.audit, icon: ScrollText },
    ...(meta?.demo_mode ? [{ to: '/playground', label: t.nav.playground, icon: FlaskConical }] : []),
  ];
  const workspaces = meta?.demo_mode ? meta.demo_workspaces || [] : [];
  const roles = meta?.demo_mode ? meta.demo_roles || [] : [];

  const nav = (className: string, itemClass: string) => (
    <nav aria-label={ui.menu} className={className}>
      {navItems.map(({ to, label, icon: Icon, end }) => (
        <NavLink
          key={to}
          to={to}
          end={end}
          className={({ isActive }) =>
            `flex shrink-0 items-center gap-3 whitespace-nowrap rounded-lg font-medium transition-colors ${itemClass} ${
              isActive ? 'bg-accent-50 text-accent-800' : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
            }`
          }
        >
          <Icon className="h-[1.15rem] w-[1.15rem] shrink-0" aria-hidden="true" />
          {label}
        </NavLink>
      ))}
    </nav>
  );

  const brand = (
    <div className="flex items-center gap-2.5">
      <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-accent-600 text-white">
        <ShieldCheck className="h-5 w-5" aria-hidden="true" />
      </span>
      <span className="whitespace-nowrap text-base font-semibold text-slate-900">{t.common.brand}</span>
    </div>
  );

  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[15rem_minmax(0,1fr)]">
      <aside className="sticky top-0 hidden h-screen flex-col border-r border-border bg-white lg:flex">
        <div className="px-5 pb-6 pt-5">{brand}</div>
        {nav('flex flex-1 flex-col gap-1 px-3', 'px-3 py-2.5 text-[0.9375rem]')}
        <p className="px-6 py-5 text-xs text-slate-500">v{meta?.version || '1.0.0'}</p>
      </aside>

      <div className="flex min-w-0 flex-col">
        <header className="sticky top-0 z-30 border-b border-border bg-white">
          <div className="flex min-h-16 flex-wrap items-center gap-x-3 gap-y-2 px-4 py-2.5 sm:px-8">
            <div className="lg:hidden">{brand}</div>
            {meta?.shadow_mode && (
              <span title={t.common.shadowBadgeTitle} className="inline-flex items-center gap-1.5 rounded-md bg-amber-50 px-2.5 py-1 text-xs font-medium text-amber-900 ring-1 ring-inset ring-amber-300">
                <Eye className="h-4 w-4 shrink-0" aria-hidden="true" />{t.common.shadowBadge}
              </span>
            )}
            {meta?.storage_mode === 'memory' && (
              <span title={isLive ? t.common.liveDemoTitle : t.common.inMemoryDemoTitle} className="hidden text-xs text-slate-500 sm:inline">
                {isLive ? t.common.liveDemo : t.common.inMemoryDemo}
              </span>
            )}
            <div className="relative ml-auto flex min-w-0 flex-wrap items-center gap-2">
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
              <LangToggle />
              <button
                type="button"
                onClick={isLive ? () => location.assign('../') : logout}
                aria-label={isLive ? t.common.exitDemo : t.common.signOut}
                title={isLive ? t.common.exitDemo : t.common.signOut}
                className="rounded-lg p-2.5 text-slate-500 transition-colors hover:bg-slate-100 hover:text-slate-900"
              >
                <LogOut className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>
          </div>
          {nav('no-scrollbar flex gap-1 overflow-x-auto border-t border-border px-3 py-2 lg:hidden', 'px-3 py-2 text-sm')}
        </header>

        <main className="w-full max-w-[120rem] flex-1 px-4 py-7 sm:px-8">
          {error && <p role="alert" className="mb-4 text-rose-700">{error}</p>}
          <Outlet />
        </main>
      </div>
    </div>
  );
}
