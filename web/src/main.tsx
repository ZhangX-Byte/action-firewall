import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import App from './App';
import { api, setStoredToken } from './api';
import { isLive, startLive } from './live';
import './index.css';

const root = createRoot(document.getElementById('root')!);
const showApp = () => root.render(<StrictMode><App /></StrictMode>);

function splash(percent: number, error?: string) {
  root.render(
    <main className="flex min-h-screen items-center justify-center bg-slate-950 px-6 text-slate-100">
      <div className="w-full max-w-sm">
        <a href="../" className="inline-flex items-center gap-2 font-semibold"><img src="../mark.svg" alt="" width="27" />Action Firewall</a>
        <h1 className="mt-8 text-2xl font-semibold">{error ? 'Demo stopped' : 'Starting your live demo'}</h1>
        {error ? (
          <div role="alert">
            <p className="my-4 text-sm text-slate-300">{error}</p>
            <button onClick={() => location.reload()} className="mr-6 text-emerald-300">Try again</button>
            <a href="../#quickstart" className="text-slate-300">Run locally</a>
          </div>
        ) : (
          <>
            <p className="mt-3 text-sm text-slate-300">The Go policy engine runs in this tab. All orders and payments are synthetic.</p>
            <progress className="mt-6 h-1.5 w-full accent-emerald-400" max="100" value={percent} aria-label="Engine download" />
            <p className="mt-2 text-xs text-slate-400">{percent === 100 ? 'Compiling the engine…' : 'Loading the engine… ' + percent + '%'}</p>
          </>
        )}
      </div>
    </main>,
  );
}

async function openDemo() {
  document.title = 'Live Demo · Action Firewall';
  if (!location.hash) history.replaceState(null, '', '#/playground');
  splash(0);
  try {
    await startLive(splash, reason => { setStoredToken(''); splash(0, reason); });
    const session = await api.demoSession('platform_admin');
    setStoredToken(session.token);
    showApp();
  } catch {
    splash(0, 'Could not start the browser demo. Check your connection or try a recent browser.');
  }
}

if (isLive) void openDemo();
else showApp();
