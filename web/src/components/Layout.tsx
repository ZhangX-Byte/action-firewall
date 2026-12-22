import {
  Activity,
  Eye,
  FileCode2,
  FlaskConical,
  Inbox,
  LogOut,
  ScrollText,
  ShieldCheck,
  UserCheck,
} from 'lucide-react';
import { NavLink, Outlet } from 'react-router-dom';
import { isLive } from '../live';
import { useAuth } from '../AuthContext';

export function Layout() {
  const { meta, switchDemoRole, logout, loading, error } = useAuth();
  const primaryPolicy = meta?.policies?.[0];

  const navItems = [
    { to: meta?.demo_mode ? '/overview' : '/', label: 'Overview', icon: Activity, end: true },
    { to: '/inbox', label: 'Action Inbox', icon: Inbox },
    { to: '/policies', label: 'Policy Studio', icon: FileCode2 },
    { to: '/audit', label: 'Audit Explorer', icon: ScrollText },
    ...(meta?.demo_mode ? [{ to: '/playground', label: 'Playground', icon: FlaskConical }] : []),
  ];

  return (
    <div className="min-h-screen flex flex-col bg-canvas">
      <header className="sticky top-0 z-30 border-b border-border bg-white/95 backdrop-blur">
        <div className="mx-auto flex h-14 max-w-[1440px] items-center justify-between gap-4 px-4 sm:px-6">
          <div className="flex items-center gap-4 min-w-0">
            <div className="flex items-center gap-2 shrink-0">
              <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-slate-900 text-white">
                <ShieldCheck className="h-4 w-4" />
              </div>
              <span className="hidden min-[370px]:inline text-sm font-semibold tracking-tight text-slate-900">Action Firewall</span>
              <span className="hidden md:inline rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] font-medium text-slate-600">
                v{meta?.version || '0.2.3'}
              </span>
              {meta?.shadow_mode && (
                <span
                  title="Shadow Mode is active: decisions are audited, but downstream writes are never executed"
                  className="inline-flex items-center gap-1 rounded border border-sky-300 bg-sky-50 px-2 py-0.5 text-[10px] font-semibold text-sky-900"
                >
                  <Eye className="h-3 w-3 shrink-0" />
                  <span>Shadow Mode · No Writes Executed</span>
                </span>
              )}
              {meta?.storage_mode === 'memory' && (
                <span
                  title={isLive ? 'In this tab only. Refresh to start over.' : 'Local in-memory trial mode'}
                  className="hidden sm:inline rounded border border-amber-200 bg-amber-50 px-1.5 py-0.5 text-[10px] font-medium text-amber-800"
                >
                  {isLive ? 'Live Demo' : 'In-Memory Demo'}
                </span>
              )}
            </div>

            <nav className="hidden xl:flex items-center gap-1">
              {navItems.map(({ to, label, icon: Icon, end }) => (
                <NavLink
                  key={to}
                  to={to}
                  end={end}
                  className={({ isActive }) =>
                    `inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors ${
                      isActive
                        ? 'bg-slate-100 text-slate-900'
                        : 'text-slate-600 hover:bg-slate-50 hover:text-slate-900'
                    }`
                  }
                >
                  <Icon className="h-3.5 w-3.5" />
                  <span>{label}</span>
                </NavLink>
              ))}
            </nav>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            {primaryPolicy && (
              <div
                title={primaryPolicy.policy_version}
                className="hidden min-[1400px]:inline-flex items-center gap-1.5 rounded-md border border-border bg-slate-50 px-2 py-1 font-mono text-[11px] text-slate-600"
              >
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                <span>{primaryPolicy.tool}</span>
                <span className="text-slate-400">·</span>
                <span>{primaryPolicy.policy_version.slice(0, 8)}</span>
              </div>
            )}

            {meta?.demo_mode && meta.demo_roles && meta.demo_roles.length > 0 ? (
              <div className="inline-flex items-center gap-1.5 rounded-md border border-border bg-white px-2 py-1">
                <UserCheck className="h-3.5 w-3.5 text-indigo-600" />
                <select
                  aria-label="Switch demo role"
                  disabled={loading}
                  value={meta.approver.approver_id}
                  onChange={(e) => {
                    void switchDemoRole(e.target.value);
                  }}
                  className="max-w-[118px] sm:max-w-none bg-transparent text-xs font-medium text-slate-800 focus:outline-none cursor-pointer"
                >
                  {meta.demo_roles.map((r) => (
                    <option key={r.id} value={r.id}>
                      {r.label}
                    </option>
                  ))}
                </select>
              </div>
            ) : (
              <div className="inline-flex items-center gap-1.5 rounded-md border border-border bg-white px-2.5 py-1 text-xs text-slate-700">
                <UserCheck className="h-3.5 w-3.5 text-slate-400" />
                <span className="font-mono">{meta?.approver.approver_id}</span>
              </div>
            )}

            <button
              type="button"
              onClick={isLive ? () => location.assign('../') : logout}
              title={isLive ? 'Exit demo' : 'Sign out'}
              className="inline-flex items-center justify-center rounded-md border border-border p-1.5 text-slate-500 hover:bg-slate-50 hover:text-slate-800 transition-colors"
            >
              <LogOut className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        {/* Mobile navigation */}
        <nav className="flex xl:hidden items-center gap-1 overflow-x-auto border-t border-border px-3 py-1.5">
          {navItems.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              className={({ isActive }) =>
                `inline-flex items-center gap-1.5 whitespace-nowrap rounded-md px-2.5 py-1 text-xs font-medium ${
                  isActive ? 'bg-slate-100 text-slate-900' : 'text-slate-600'
                }`
              }
            >
              <Icon className="h-3.5 w-3.5" />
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
