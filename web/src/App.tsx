import { ShieldCheck } from 'lucide-react';
import { useState } from 'react';
import { BrowserRouter, HashRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider, useAuth } from './AuthContext';
import { isLive } from './live';
import { Layout } from './components/Layout';
import { Audit } from './pages/Audit';
import { Inbox } from './pages/Inbox';
import { Overview } from './pages/Overview';
import { Playground } from './pages/Playground';
import { Policies } from './pages/Policies';

function LoginScreen() {
  const { login, tryDemoMode, loading, error } = useAuth();
  const [input, setInput] = useState('');

  return (
    <div className="flex min-h-screen items-center justify-center bg-canvas px-4">
      <div className="w-full max-w-sm rounded-xl border border-border bg-white p-6 shadow-sm">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-slate-900 text-white">
            <ShieldCheck className="h-4 w-4" />
          </div>
          <div>
            <h1 className="text-sm font-semibold text-slate-900">Action Firewall</h1>
            <p className="text-xs text-slate-500">Approver &amp; Audit Console · v0.2.1</p>
          </div>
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
              Approver Bearer Token
            </label>
            <input
              id="bearer"
              type="password"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Enter configured token…"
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
            {loading ? 'Verifying…' : 'Sign in'}
          </button>
        </form>

        <div className="mt-4 border-t border-border pt-4">
          <button
            type="button"
            disabled={loading}
            onClick={() => void tryDemoMode()}
            className="w-full rounded-md border border-border bg-slate-50 px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50"
          >
            Enter Demo Mode
          </button>
          <p className="mt-2 text-center text-[11px] text-slate-400">
            Tokens are held only in sessionStorage and never logged.
          </p>
        </div>
      </div>
    </div>
  );
}

function AppRoutes() {
  const { meta, loading } = useAuth();

  if (loading && !meta) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-canvas text-xs text-slate-500">
        Connecting to Action Firewall…
      </div>
    );
  }
  if (!meta && isLive) return (
    <div className="mx-auto max-w-lg p-8">
      <p>Could not start this demo session.</p>
      <button className="underline" onClick={() => location.reload()}>Restart demo</button>
    </div>
  );
  if (!meta) return <LoginScreen />;

  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Overview />} />
        <Route path="/inbox" element={<Inbox />} />
        <Route path="/policies" element={<Policies />} />
        <Route path="/audit" element={<Audit />} />
        {meta.demo_mode && <Route path="/playground" element={<Playground />} />}
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}

export default function App() {
  const Router = isLive ? HashRouter : BrowserRouter;
  return (
    <AuthProvider>
      <Router>
        <AppRoutes />
      </Router>
    </AuthProvider>
  );
}
