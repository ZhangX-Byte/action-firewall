import { ArrowLeft, Building2, ChevronDown, ClipboardCheck, FileClock, FlaskConical, House, LogOut, SlidersHorizontal, UserCheck, UserRound } from 'lucide-react';
import { useEffect, useRef } from 'react';
import { NavLink, Outlet, useLocation } from 'react-router-dom';
import { isLive } from '../live';
import { useAuth } from '../AuthContext';
import { LangToggle, useI18n } from '../i18n';
import { usePeople } from '../i18n/people';
import { useWords } from '../i18n/words';
import { BrandMark } from './art';
import { Account } from './People';
import { Note } from './ui';

function Picker({ icon: Icon, label, title, value, options, disabled, maxClass = 'max-w-[9.5rem] sm:max-w-[11rem]', onChange }: {
  icon: typeof UserRound;
  label: string;
  title?: string;
  value: string;
  options: [string, string][];
  disabled: boolean;
  maxClass?: string;
  onChange: (id: string) => void;
}) {
  return (
    <label
      title={title || label}
      className="relative inline-flex h-[32px] min-w-0 items-center max-lg:flex-1 rounded-[5px] border border-border bg-white text-slate-800 transition-colors hover:border-slate-400 hover:bg-[#fafafa]"
    >
      <Icon className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-slate-500" aria-hidden="true" />
      <select
        aria-label={label}
        disabled={disabled}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className={`h-full min-w-0 max-lg:w-full max-lg:!max-w-full ${maxClass} [field-sizing:content] cursor-pointer appearance-none truncate rounded-[5px] bg-transparent py-1 pl-7 pr-6 text-xs font-medium text-slate-900 disabled:opacity-50`}
      >
        {options.map(([id, text]) => <option key={id} value={id}>{text}</option>)}
      </select>
      <ChevronDown className="pointer-events-none absolute right-1.5 h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
    </label>
  );
}

export function Layout() {
  const { meta, switchDemoRole, switchDemoWorkspace, logout, loading, error } = useAuth();
  const { t, lang, roleLabel, workspaceShort, workspaceFull } = useI18n();
  const { ui } = useWords();
  const people = usePeople();
  const nav = useRef<HTMLElement>(null);
  const { pathname } = useLocation();

  useEffect(() => {
    const row = nav.current;
    const here = row?.querySelector<HTMLElement>('[aria-current=page]');
    if (row && here) row.scrollLeft = here.offsetLeft - row.offsetLeft - (row.clientWidth - here.offsetWidth) / 2;
  }, [pathname, meta, lang]);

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
  const activeWs = workspaces.find((ws) => ws.id === (meta?.demo_workspace || workspaces[0]?.id));

  return (
    <div className="flex min-h-screen flex-col bg-white">
      {/* Keep language and exit next to the brand on narrow screens. */}
      <header className="z-30 border-b border-border bg-white/95 backdrop-blur-md sm:sticky sm:top-0">
        <div className="swiss-wrap flex flex-wrap items-center justify-between gap-x-1 sm:gap-x-3 xl:h-[60px] xl:flex-nowrap">
          <div className="order-1 flex h-[52px] shrink-0 items-center gap-2 pl-2 sm:pl-6 xl:h-[60px]">
            <BrandMark className="h-[20px] w-[18px]" />
            <span className="whitespace-nowrap text-[15px] font-bold tracking-[-0.035em] text-slate-900">{t.common.brand}</span>
            {isLive && (
              <span className="hidden rounded-[4px] border border-border bg-[#fafafa] px-1.5 py-0.5 font-mono text-[10px] font-semibold tracking-[0.04em] text-slate-600 sm:inline-block">
                WASM
              </span>
            )}
          </div>

          <nav
            ref={nav}
            aria-label={ui.menu}
            className="no-scrollbar order-3 grid min-w-0 basis-full grid-cols-3 items-stretch gap-x-0.5 overflow-x-auto border-t border-border sm:flex sm:h-[40px] sm:px-2 md:px-6 xl:order-2 xl:h-[60px] xl:flex-1 xl:basis-auto xl:border-t-0 xl:px-2"
          >
            {navItems.map(({ to, label, icon: Icon, end }) => (
              <NavLink
                key={to}
                to={to}
                end={end}
                className={({ isActive }) =>
                  `relative flex shrink-0 items-center gap-1.5 whitespace-nowrap text-[13px] max-sm:min-h-10 max-sm:justify-center max-sm:text-xs sm:px-2 xl:max-2xl:px-1.5 2xl:px-2.5 font-medium transition-colors ${
                    isActive
                      ? 'text-slate-900 after:absolute after:inset-x-1.5 after:bottom-0 after:h-[2px] after:bg-accent-600 after:content-[""]'
                      : 'text-slate-500 hover:text-slate-900'
                  }`
                }
              >
                <Icon className="h-3.5 w-3.5 shrink-0 max-[360px]:hidden" aria-hidden="true" />
                {label}
              </NavLink>
            ))}
          </nav>

          <div className="order-2 flex min-w-0 max-w-full flex-wrap items-center justify-end gap-2 px-2 pb-2 max-lg:basis-full sm:px-6 lg:ml-auto lg:flex-nowrap lg:p-0 xl:order-3 xl:ml-0">
            {meta?.shadow_mode && (
              <span
                title={t.common.shadowBadgeTitle}
                className="hidden h-[32px] items-center gap-1.5 whitespace-nowrap rounded-[5px] border border-border bg-white px-2.5 font-mono text-[11px] font-semibold text-slate-800 md:inline-flex"
              >
                <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-[#d97706]" aria-hidden="true" />
                {t.common.shadowBadge}
              </span>
            )}
            {workspaces.length > 1 && (
              <Picker
                icon={Building2}
                label={t.common.switchWorkspaceAria}
                title={activeWs ? workspaceFull(activeWs.id, activeWs.label) : t.common.switchWorkspaceAria}
                disabled={loading}
                maxClass="max-w-[7.25rem] sm:max-w-[8.5rem]"
                value={meta!.demo_workspace || workspaces[0].id}
                options={workspaces.map((ws) => [ws.id, workspaceShort(ws.id, ws.label)])}
                onChange={(id) => void switchDemoWorkspace(id)}
              />
            )}
            {roles.length > 0 ? (
              <Picker
                icon={UserRound}
                label={t.common.switchRoleAria}
                disabled={loading}
                maxClass="max-w-[8.75rem] sm:max-w-[10.5rem] 2xl:max-w-[12.5rem]"
                value={meta!.approver.approver_id}
                options={roles.map((r) => [r.id, roleLabel(r.id, r.label)])}
                onChange={(id) => void switchDemoRole(id)}
              />
            ) : meta && <Account who={meta.approver} />}
          </div>
          <div className="order-1 flex shrink-0 items-center gap-1.5 pr-2 sm:pr-6 lg:order-2 xl:order-3">
            <LangToggle />
            <button
              type="button"
              onClick={isLive ? () => location.assign('../') : logout}
              aria-label={isLive ? t.common.exitDemo : t.common.signOut}
              title={isLive ? t.common.exitDemo : t.common.signOut}
              className="inline-flex h-[32px] shrink-0 items-center gap-1.5 rounded-[5px] border border-border bg-white px-2.5 text-xs font-medium text-slate-700 transition-colors hover:border-slate-400 hover:bg-[#fafafa] hover:text-slate-900"
            >
              {isLive ? <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" /> : <LogOut className="h-3.5 w-3.5" aria-hidden="true" />}
              <span className="hidden 2xl:inline">{isLive ? t.common.exitDemo : t.common.signOut}</span>
            </button>
          </div>
        </div>
      </header>

      <main className="swiss-wrap swiss-cross flex-1 bg-white px-4 pb-8 pt-5 sm:px-6">
        {meta?.shadow_mode && (
          <Note kind="warn" className="mb-4 md:hidden">
            {t.common.shadowBadge}
          </Note>
        )}
        {error && (
          <Note kind="err" className="mb-4">
            {error}
          </Note>
        )}
        <Outlet />
      </main>

      <footer className="border-t border-border bg-[#fafafa]">
        <div className="swiss-wrap swiss-cross flex flex-wrap items-center justify-between gap-2 px-4 py-3 font-mono text-xs text-slate-500 sm:px-6">
          <span>
            {t.common.brand} v{meta?.version || '1.0.0'}
            {meta?.storage_mode === 'memory' && ` · ${isLive ? t.common.liveDemoTitle : t.common.inMemoryDemoTitle}`}
            {meta?.demo_mode && meta.storage_mode === 'mysql' && ` · ${t.playground.sharedData}`}
          </span>
          {isLive && (
            <a href="../" className="font-sans font-medium text-slate-700 underline decoration-slate-300 underline-offset-4 hover:text-slate-900 hover:decoration-slate-900">
              {t.common.exitDemo} →
            </a>
          )}
        </div>
      </footer>
    </div>
  );
}
