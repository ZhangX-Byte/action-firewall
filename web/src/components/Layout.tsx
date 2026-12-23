import {
  Activity,
  Building2,
  Check,
  ChevronDown,
  Eye,
  FileCode2,
  FlaskConical,
  Inbox,
  LogOut,
  ScrollText,
  ShieldCheck,
  UserCheck,
} from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { NavLink, Outlet } from 'react-router-dom';
import { isLive } from '../live';
import { useAuth } from '../AuthContext';
import { LangToggle, useI18n } from '../i18n';

export function Layout() {
  const { meta, switchDemoRole, switchDemoWorkspace, logout, loading, error } = useAuth();
  const { t, roleLabel, workspaceShort, workspaceFull } = useI18n();
  const [wsOpen, setWsOpen] = useState(false);
  const wsMenuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!wsOpen) return;
    const onPointerDown = (e: MouseEvent) => {
      if (wsMenuRef.current && !wsMenuRef.current.contains(e.target as Node)) {
        setWsOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setWsOpen(false);
    };
    document.addEventListener('mousedown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [wsOpen]);

  const navItems = [
    { to: meta?.demo_mode ? '/overview' : '/', label: t.nav.overview, icon: Activity, end: true },
    { to: '/inbox', label: t.nav.inbox, icon: Inbox },
    { to: '/policies', label: t.nav.policies, icon: FileCode2 },
    { to: '/audit', label: t.nav.audit, icon: ScrollText },
    ...(meta?.demo_mode ? [{ to: '/playground', label: t.nav.playground, icon: FlaskConical }] : []),
  ];

  const activeWorkspace = meta?.demo_workspaces?.find(
    (ws) => ws.id === (meta.demo_workspace || meta.demo_workspaces?.[0]?.id),
  );

  return (
    <div className="min-h-screen flex flex-col bg-canvas">
      <header className="sticky top-0 z-30 border-b border-border bg-white/95 backdrop-blur">
        {/* What does not fit into one row goes to a second one. */}
        <div className="mx-auto flex min-h-14 max-w-[1440px] flex-wrap items-center justify-between gap-x-2.5 gap-y-2 px-4 py-2 sm:px-6">
          <div className="flex items-center gap-3 min-w-0 max-w-full">
            <div className="flex flex-wrap items-center gap-2 min-w-0">
              <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-slate-900 text-white shrink-0">
                <ShieldCheck className="h-4 w-4" />
              </div>
              <span className="whitespace-nowrap text-sm font-semibold tracking-tight text-slate-900">
                {t.common.brand}
              </span>
              <span className="hidden md:inline whitespace-nowrap rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] font-medium text-slate-600">
                v{meta?.version || '0.5.0'}
              </span>
              {meta?.shadow_mode && (
                <span
                  title={t.common.shadowBadgeTitle}
                  className="inline-flex items-center gap-1 whitespace-nowrap shrink-0 rounded border border-sky-300 bg-sky-50 px-2 py-0.5 text-[10px] font-semibold text-sky-900"
                >
                  <Eye className="h-3 w-3 shrink-0" />
                  <span>{t.common.shadowBadge}</span>
                </span>
              )}
              {meta?.storage_mode === 'memory' && (
                <span
                  title={isLive ? t.common.liveDemoTitle : t.common.inMemoryDemoTitle}
                  className="hidden sm:inline whitespace-nowrap shrink-0 rounded border border-amber-200 bg-amber-50 px-1.5 py-0.5 text-[10px] font-medium text-amber-800"
                >
                  {isLive ? t.common.liveDemo : t.common.inMemoryDemo}
                </span>
              )}
            </div>

            <nav className="hidden min-[1420px]:flex items-center gap-1 shrink-0">
              {navItems.map(({ to, label, icon: Icon, end }) => (
                <NavLink
                  key={to}
                  to={to}
                  end={end}
                  className={({ isActive }) =>
                    `inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors ${
                      isActive
                        ? 'bg-slate-100 text-slate-900'
                        : 'text-slate-600 hover:bg-slate-50 hover:text-slate-900'
                    }`
                  }
                >
                  <Icon className="h-3.5 w-3.5 shrink-0" />
                  <span>{label}</span>
                </NavLink>
              ))}
            </nav>
          </div>

          <div className="flex min-w-0 max-w-full items-center gap-2">
            {meta?.demo_mode && meta.demo_workspaces && meta.demo_workspaces.length > 1 && activeWorkspace && (
              <div ref={wsMenuRef} className="relative shrink-0">
                <button
                  type="button"
                  disabled={loading}
                  aria-haspopup="listbox"
                  aria-expanded={wsOpen}
                  aria-label={`${t.common.switchWorkspaceAria}: ${workspaceShort(activeWorkspace.id, activeWorkspace.label)}`}
                  title={`${workspaceFull(activeWorkspace.id, activeWorkspace.label)} (${activeWorkspace.id})`}
                  onClick={() => setWsOpen((v) => !v)}
                  className="inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 rounded-md border border-indigo-200 bg-indigo-50/70 px-2.5 py-1 text-xs font-semibold text-indigo-950 hover:bg-indigo-100/70 disabled:opacity-50"
                >
                  <Building2 className="h-3.5 w-3.5 text-indigo-700 shrink-0" />
                  <span className="hidden min-[480px]:inline">{workspaceShort(activeWorkspace.id, activeWorkspace.label)}</span>
                  <ChevronDown className={`h-3 w-3 text-indigo-700 transition-transform ${wsOpen ? 'rotate-180' : ''}`} />
                </button>
                {wsOpen && (
                  <div
                    role="listbox"
                    aria-label={t.common.workspacesAria}
                    className="absolute left-0 mt-1.5 w-64 rounded-lg border border-border bg-white p-1 shadow-lg z-40"
                  >
                    {meta.demo_workspaces.map((ws) => {
                      const selected = ws.id === activeWorkspace.id;
                      return (
                        <button
                          key={ws.id}
                          type="button"
                          role="option"
                          aria-selected={selected}
                          onClick={() => {
                            setWsOpen(false);
                            if (!selected) void switchDemoWorkspace(ws.id);
                          }}
                          className={`flex w-full items-start justify-between gap-2 rounded-md px-2.5 py-2 text-left transition-colors ${
                            selected ? 'bg-indigo-50 text-indigo-950' : 'text-slate-700 hover:bg-slate-50'
                          }`}
                        >
                          <div className="min-w-0">
                            <div className="text-xs font-semibold">{workspaceFull(ws.id, ws.label)}</div>
                            <div className="font-mono text-[10px] text-slate-500">{ws.id}</div>
                          </div>
                          {selected && <Check className="h-3.5 w-3.5 shrink-0 text-indigo-700 mt-0.5" />}
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            )}

            {meta?.demo_mode && meta.demo_roles && meta.demo_roles.length > 0 ? (
              <div className="inline-flex min-w-0 items-center gap-1.5 rounded-md border border-border bg-white px-2 py-1">
                <UserCheck className="h-3.5 w-3.5 text-indigo-600 shrink-0" />
                <select
                  aria-label={t.common.switchRoleAria}
                  disabled={loading}
                  value={meta.approver.approver_id}
                  onChange={(e) => {
                    void switchDemoRole(e.target.value);
                  }}
                  className="min-w-0 max-w-[122px] sm:max-w-[155px] bg-transparent text-xs font-medium text-slate-800 focus:outline-none cursor-pointer truncate"
                >
                  {meta.demo_roles.map((r) => (
                    <option key={r.id} value={r.id}>
                      {roleLabel(r.id, r.label)}
                    </option>
                  ))}
                </select>
              </div>
            ) : (
              <div title={meta?.approver.approver_id} className="inline-flex min-w-0 items-center gap-1.5 rounded-md border border-border bg-white px-2.5 py-1 text-xs text-slate-700">
                <UserCheck className="h-3.5 w-3.5 text-slate-400 shrink-0" />
                <span className="truncate font-mono">{meta?.approver.approver_id}</span>
              </div>
            )}

            <LangToggle />

            <button
              type="button"
              onClick={isLive ? () => location.assign('../') : logout}
              title={isLive ? t.common.exitDemo : t.common.signOut}
              className="inline-flex items-center justify-center shrink-0 rounded-md border border-border p-1.5 text-slate-500 hover:bg-slate-50 hover:text-slate-800 transition-colors"
            >
              <LogOut className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        {/* Mobile & compact navigation */}
        <nav className="flex min-[1420px]:hidden items-center gap-1 overflow-x-auto border-t border-border px-3 py-1.5">
          {navItems.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              className={({ isActive }) =>
                `inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 rounded-md px-2.5 py-1 text-xs font-medium ${
                  isActive ? 'bg-slate-100 text-slate-900' : 'text-slate-600'
                }`
              }
            >
              <Icon className="h-3.5 w-3.5 shrink-0" />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>
      </header>

      <main className="mx-auto w-full min-w-0 max-w-[1440px] flex-1 px-4 py-6 sm:px-6">
        {error && <p role="alert" className="mb-4 text-sm text-rose-700">{error}</p>}
        <Outlet />
      </main>
    </div>
  );
}
