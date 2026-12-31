import { lazy, Suspense, useEffect, useState } from 'react';
import { BrowserRouter, HashRouter, Navigate, Route, Routes } from 'react-router-dom';
import { api } from './api';
import { AuthProvider, explainSignIn, useAuth } from './AuthContext';
import { Accounts } from './components/Accounts';
import { fill, I18nProvider, LangToggle, useI18n } from './i18n';
import { isLive } from './live';
import { probeLocalMode } from './local/api';
import { startSignIn } from './signin';
import { BrandMark } from './components/art';
import { Layout } from './components/Layout';
import { Note } from './components/ui';
import { returnFromTeam, visitingTeam } from './workspace';
import { useWorkspaceText } from './i18n/workspace';

const LocalApp = lazy(() => import('./local/LocalApp').then((module) => ({ default: module.LocalApp })));

const Scenarios = lazy(() => import('./pages/Scenarios').then(module => ({ default: module.Scenarios })));
const Actions = lazy(() => import('./pages/Actions').then(module => ({ default: module.Actions })));
const Alerts = lazy(() => import('./pages/Alerts').then(module => ({ default: module.Alerts })));
const Audit = lazy(() => import('./pages/Audit').then(module => ({ default: module.Audit })));
const Members = lazy(() => import('./pages/Members').then(module => ({ default: module.Members })));
const Delegations = lazy(() => import('./pages/Delegations').then(module => ({ default: module.Delegations })));
const Inbox = lazy(() => import('./pages/Inbox').then(module => ({ default: module.Inbox })));
const Overview = lazy(() => import('./pages/Overview').then(module => ({ default: module.Overview })));
const Policies = lazy(() => import('./pages/Policies').then(module => ({ default: module.Policies })));

function LoginScreen() {
  const { login, loading, error, demo, switchDemoRole, logout } = useAuth();
  const w = useWorkspaceText();
  const { t } = useI18n();

  const [input, setInput] = useState('');
  const [providers, setProviders] = useState<string[]>(); // unknown until the gateway has answered
  const [byToken, setByToken] = useState(false);
  const [opening, setOpening] = useState('');
  const [failure, setFailure] = useState('');
  const withToken = byToken || providers?.length === 0;

  useEffect(() => {
    if (demo) return;
    let current = true;
    api.signIns().then((r) => r.providers, () => []).then((names) => { if (current) setProviders(names); });
    // Somebody who comes back with the button of the browser finds the page as it was left.
    const shown = (e: PageTransitionEvent) => { if (e.persisted) setOpening(''); };
    window.addEventListener('pageshow', shown);
    return () => { current = false; window.removeEventListener('pageshow', shown); };
  }, [demo]);

  const open = async (name: string) => {
    setOpening(name);
    setFailure('');
    try {
      await startSignIn(name);
    } catch (e) {
      setFailure(explainSignIn(e, t));
      setOpening('');
    }
  };

  return (
    <main className="entry">
      <div className="entry-card">
        <div className="flex items-center justify-between gap-3">
          <span className="brand"><BrandMark className="h-6 w-6"/>{t.common.brand}</span>
          <LangToggle />
        </div>
        <div className="space-y-4">
          <h1>{demo ? t.console.choose : t.console.signIn}</h1>
          {!demo && !isLive && <p className="break-all text-sm text-slate-600">{w('team')} · {location.origin}</p>}
          {!demo && !isLive && visitingTeam() && <button className="btn-link" onClick={() => {logout(); returnFromTeam();}}>{w('disconnect')}</button>}
          {demo && <Accounts onSelect={(id, workspace) => void switchDemoRole(id, workspace)} />}
          {(failure || error) && <Note kind="err">{failure || error}</Note>}
          {!demo && providers?.map((name) => (
            <button key={name} type="button" autoFocus={name === providers[0]} disabled={loading || opening !== ''} onClick={() => void open(name)}
              className="btn-primary w-full !whitespace-normal !py-3.5 text-lg [overflow-wrap:anywhere] [text-autospace:normal]">
              {opening === name ? t.login.opening : fill(t.login.signInWith, { name })}
            </button>
          ))}
          {!demo && providers && !withToken && <button type="button" className="btn-link" onClick={() => setByToken(true)}>{t.login.useToken}</button>}
          {!demo && withToken && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                setFailure('');
                void login(input).catch(() => {});
              }}
              className="space-y-6"
            >
              <div>
                <label htmlFor="bearer" className="label">{t.login.tokenLabel}</label>
                <input
                  id="bearer"
                  type="password"
                  autoComplete="off"
                  autoFocus
                  value={input}
                  onChange={(e) => setInput(e.target.value)}
                  placeholder={t.login.tokenPlaceholder}
                  className="input !py-3.5 text-base"
                />
              </div>
              <button type="submit" disabled={loading} className={`${providers?.length ? 'btn-quiet' : 'btn-primary'} w-full !py-3.5 text-lg`}>
                {loading ? t.login.verifying : t.login.signIn}
              </button>
              <p className="text-slate-500">{t.login.tokenNotice}</p>
            </form>
          )}
        </div>
      </div>
    </main>
  );
}

function AppRoutes() {
  const { meta, started } = useAuth();
  const { t } = useI18n();

  // Not during a sign-in: the page would lose what somebody has typed.
  if (!started && !meta) {
    return (
      <div className="flex min-h-screen items-center justify-center text-sm text-slate-600">
        {t.common.connecting}
      </div>
    );
  }
  if (!meta) return <LoginScreen />;

  return (
    <Routes key={JSON.stringify([meta.approver.tenant_id,meta.approver.approver_id,meta.approver.issuer])}>
      <Route element={<Layout />}>
        <Route index element={<Navigate to={meta.demo_mode ? "/records" : "/inbox"} replace />} />
        <Route path="/records" element={<Inbox key="records" records />} />
        <Route path="/overview" element={<Overview />} />
        <Route path="/scenarios" element={<Scenarios />} />
        <Route path="/actions" element={<Actions />} />
        <Route path="/actions/:tool" element={<Actions />} />
        <Route path="/inbox" element={<Inbox key="queue" />} />
        <Route path="/alerts" element={<Alerts />} />
        <Route path="/members" element={<Members />} />
        <Route path="/delegations" element={<Delegations />} />
        <Route path="/policies" element={<Policies />} />
        <Route path="/audit" element={<Audit />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}

function RootShell() {
  const { t } = useI18n();
  const [localInfo, setLocalInfo] = useState<{ mode: 'local'; version: string } | null | undefined>(
    isLive ? null : undefined,
  );

  useEffect(() => {
    if (isLive) return;
    let active = true;
    void probeLocalMode().then((res) => {
      if (active) setLocalInfo(res);
    });
    return () => {
      active = false;
    };
  }, []);

  if (localInfo === undefined) {
    return (
      <div className="flex min-h-screen items-center justify-center text-sm text-slate-600">
        {t.common.connecting}
      </div>
    );
  }
  if (localInfo?.mode === 'local') {
    return (
      <Suspense
        fallback={
          <div className="flex min-h-screen items-center justify-center text-sm text-slate-600">
            {t.common.connecting}
          </div>
        }
      >
        <LocalApp version={localInfo.version} />
      </Suspense>
    );
  }
  return (
    <AuthProvider>
      <AppRoutes />
    </AuthProvider>
  );
}

export default function App() {
  const Router = isLive ? HashRouter : BrowserRouter;
  return (
    <I18nProvider>
      <Router>
        <RootShell />
      </Router>
    </I18nProvider>
  );
}
