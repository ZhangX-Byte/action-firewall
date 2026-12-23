import { ShieldCheck } from 'lucide-react';
import { useState } from 'react';
import { BrowserRouter, HashRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider, useAuth } from './AuthContext';
import { DemoProvider } from './DemoContext';
import { I18nProvider, LangToggle, useI18n } from './i18n';
import { isLive } from './live';
import { Layout } from './components/Layout';
import { Audit } from './pages/Audit';
import { Inbox } from './pages/Inbox';
import { Overview } from './pages/Overview';
import { Playground } from './pages/Playground';
import { Policies } from './pages/Policies';

function LoginScreen() {
  const { login, loading, error } = useAuth();
  const { t } = useI18n();
  const [input, setInput] = useState('');

  return (
    <div className="flex min-h-screen items-center justify-center bg-canvas px-4">
      <div className="w-full max-w-sm rounded-xl border border-border bg-white p-6 shadow-sm">
        <div className="flex items-start justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-slate-900 text-white shrink-0">
              <ShieldCheck className="h-4 w-4" />
            </div>
            <div>
              <h1 className="text-sm font-semibold text-slate-900">{t.common.brand}</h1>
              <p className="text-xs text-slate-500">{t.common.consoleSubtitle} · v0.3.2</p>
            </div>
          </div>
          <LangToggle />
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            void login(input).catch(() => {});
          }}
          className="mt-6 space-y-3"
        >
          <div>
            <label htmlFor="bearer" className="block text-xs font-medium text-slate-700">
              {t.login.tokenLabel}
            </label>
            <input
              id="bearer"
              type="password"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder={t.login.tokenPlaceholder}
              className="mt-1 w-full rounded-md border border-border px-3 py-2 font-mono text-xs text-slate-900 focus:border-slate-500 focus:outline-none"
            />
          </div>

          {error && (
            <div className="rounded-md border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-xs text-rose-700">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full rounded-md bg-slate-900 px-3 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
          >
            {loading ? t.login.verifying : t.login.signIn}
          </button>
        </form>

        <div className="mt-4 border-t border-border pt-4">
          <p className="mt-2 text-center text-[11px] text-slate-400">
            {t.login.tokenNotice}
          </p>
        </div>
      </div>
    </div>
  );
}

function AppRoutes() {
  const { meta, loading } = useAuth();
  const { t } = useI18n();

  if (loading && !meta) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-canvas text-xs text-slate-500">
        {t.common.connecting}
      </div>
    );
  }
  if (!meta && isLive) return (
    <div className="mx-auto max-w-lg p-8">
      <p>{t.common.demoStartError}</p>
      <button className="underline" onClick={() => location.reload()}>{t.common.restartDemo}</button>
    </div>
  );
  if (!meta) return <LoginScreen />;

  return (
    <DemoProvider>
    <Routes>
      <Route element={<Layout />}>
        <Route index element={meta.demo_mode ? <Navigate to="/playground" replace /> : <Overview />} />
        {meta.demo_mode && <Route path="/overview" element={<Overview />} />}
        <Route path="/inbox" element={<Inbox />} />
        <Route path="/policies" element={<Policies />} />
        <Route path="/audit" element={<Audit />} />
        {meta.demo_mode && <Route path="/playground" element={<Playground />} />}
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
    </DemoProvider>
  );
}

export default function App() {
  const Router = isLive ? HashRouter : BrowserRouter;
  return (
    <I18nProvider>
      <AuthProvider>
        <Router>
          <AppRoutes />
        </Router>
      </AuthProvider>
    </I18nProvider>
  );
}
