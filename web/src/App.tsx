import { useEffect, useState } from 'react';
import { BrowserRouter, HashRouter, Navigate, Route, Routes } from 'react-router-dom';
import { api } from './api';
import { AuthProvider, explainSignIn, useAuth } from './AuthContext';
import { DemoProvider } from './DemoContext';
import { fill, I18nProvider, LangToggle, useI18n } from './i18n';
import { isLive } from './live';
import { startSignIn } from './signin';
import { Art } from './components/art';
import { Layout } from './components/Layout';
import { Note } from './components/ui';
import { useWords } from './i18n/words';
import { Audit } from './pages/Audit';
import { Delegations } from './pages/Delegations';
import { Inbox } from './pages/Inbox';
import { Overview } from './pages/Overview';
import { Playground } from './pages/Playground';
import { Policies } from './pages/Policies';

function LoginScreen() {
  const { login, loading, error } = useAuth();
  const { t } = useI18n();
  const { ui } = useWords();
  const [input, setInput] = useState('');
  const [providers, setProviders] = useState<string[]>(); // unknown until the gateway has answered
  const [byToken, setByToken] = useState(false);
  const [opening, setOpening] = useState('');
  const [failure, setFailure] = useState('');
  const withToken = byToken || providers?.length === 0;

  useEffect(() => {
    let current = true;
    api.signIns().then((r) => r.providers, () => []).then((names) => { if (current) setProviders(names); });
    // Somebody who comes back with the button of the browser finds the page as it was left.
    const shown = (e: PageTransitionEvent) => { if (e.persisted) setOpening(''); };
    window.addEventListener('pageshow', shown);
    return () => { current = false; window.removeEventListener('pageshow', shown); };
  }, []);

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
    <main className="grid min-h-screen lg:grid-cols-[minmax(0,11fr)_minmax(0,9fr)]">
      <div className="relative hidden overflow-hidden bg-canvas lg:block">
        <Art name="login" className="absolute inset-0 h-full w-full !object-cover object-[50%_72%] !mix-blend-normal" />
      </div>
      <div className="flex min-w-0 flex-col bg-white px-6 py-6 sm:px-12 xl:px-20">
        <div className="flex items-center justify-between gap-3">
          <span className="flex items-center gap-2.5 text-lg font-extrabold text-slate-900"><Art name="gate" className="h-11 w-11" />{t.common.brand}</span>
          <LangToggle />
        </div>
        <div className="my-auto w-full max-w-[34rem] space-y-6 py-10">
          {/* A line may end after a comma, not within a phrase. */}
          <h1 className="text-3xl font-black text-slate-900 xl:text-4xl">{ui.welcome.split(/(?<=[，、])/).map((part) => <span key={part} className="inline-block">{part}</span>)}</h1>
          {(failure || error) && <Note kind="err">{failure || error}</Note>}
          {providers?.map((name) => (
            <button key={name} type="button" autoFocus={name === providers[0]} disabled={loading || opening !== ''} onClick={() => void open(name)}
              className="btn-primary w-full !whitespace-normal !py-3.5 text-lg [overflow-wrap:anywhere] [text-autospace:normal]">
              {opening === name ? t.login.opening : fill(t.login.signInWith, { name })}
            </button>
          ))}
          {providers && !withToken && <button type="button" className="btn-link" onClick={() => setByToken(true)}>{t.login.useToken}</button>}
          {withToken && (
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
        <p className="text-xs text-slate-500">{t.common.consoleSubtitle} · v1.0.0</p>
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
        <Route path="/delegations" element={<Delegations />} />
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
