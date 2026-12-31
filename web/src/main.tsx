import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import App from './App';
import { fill, loadStartupMessages, startupMessages } from './i18n';
import { isLive, startLive } from './live';
import { setStoredToken, enableConsoleSessions } from './session';
import { takeAnswer } from './signin';
import { beginTeamVisit, endWorkspace, guardTeamVisit } from './workspace';
import './index.css';

const root = createRoot(document.getElementById('root')!);
const showApp = () => root.render(<StrictMode><App /></StrictMode>);

function splash(t: ReturnType<typeof startupMessages>, percent: number, error?: string) {
  root.render(
    <main className="flex min-h-screen items-center justify-center bg-white px-6 text-slate-900">
      <div className="card w-full max-w-md p-6">
        <a href="../" className="inline-flex items-center gap-2 text-[15px] font-bold tracking-[-0.035em] text-slate-900">
          <img src="../mark.svg" alt="" width="20" height="22" />
          Action Firewall
          <span className="rounded-[4px] border border-border bg-[#fafafa] px-1.5 py-0.5 font-mono text-[10px] font-semibold tracking-[0.04em] text-slate-600">WASM</span>
        </a>
        <h1 className="mt-5 text-lg font-semibold tracking-[-0.02em] text-slate-900">{error ? t.stopped : t.title}</h1>
        {error ? (
          <div role="alert" className="mt-3">
            <p className="rounded-[5px] border border-border border-l-2 border-l-[#dc2626] bg-[#fafafa] px-3.5 py-2.5 text-sm text-slate-800">{error}</p>
            <div className="mt-4 flex items-center gap-3">
              <button onClick={() => location.reload()} className="btn-primary">{t.retry}</button>
              <a href="../#quickstart" className="btn-quiet">{t.local}</a>
            </div>
          </div>
        ) : (
          <>
            <p className="mt-2 text-sm leading-relaxed text-slate-600">{t.description}</p>
            <div className="mt-5 h-1 w-full overflow-hidden rounded-full bg-slate-200" role="progressbar" aria-label={t.progress} aria-valuemin={0} aria-valuemax={100} aria-valuenow={percent}>
              <div className="h-full bg-accent-600 transition-all duration-150" style={{ width: `${Math.max(4, percent)}%` }} />
            </div>
            <p className="mt-2 font-mono text-xs text-slate-500">{percent === 100 ? t.compiling : fill(t.downloading, { percent })}</p>
          </>
        )}
      </div>
    </main>,
  );
}

async function openDemo() {
  document.title = 'Live Demo · Action Firewall';
  if (!location.hash || location.hash.startsWith('#/playground')) history.replaceState(null, '', location.hash.replace('#/playground', '#/inbox') || '#/overview');
  const messages = await loadStartupMessages();
  splash(messages, 0);
  try {
    await startLive(percent => splash(messages, percent), reason => { setStoredToken(''); splash(messages, 0, reason); }, messages);
    showApp();
  } catch {
    splash(messages, 0, messages.failed);
  }
}

enableConsoleSessions();
if (isLive) void openDemo();
else {
  if (beginTeamVisit()) setStoredToken('');
  guardTeamVisit(window, () => setStoredToken(''));
  window.addEventListener('pagehide', () => {
    endWorkspace();
    document.documentElement.style.visibility = 'hidden';
  });
  window.addEventListener('pageshow', e => {
    if (e.persisted) location.reload();
  });
  takeAnswer();
  showApp();
}
