/// <reference types="vite/client" />

// Only the dedicated Pages build uses this transport. Native console builds
// continue using same-origin HTTP and never start a worker.
export const isLive = import.meta.env.MODE === 'live';
let worker: Worker | undefined;
let requestID = 0;
const pending = new Map<number, { resolve: (res: Response) => void; reject: (err: Error) => void }>();

export function startLive(progress: (percent: number) => void, onStop: (reason: string) => void) {
  return new Promise<void>((resolve, reject) => {
    const engine = new Worker('./' + import.meta.env.VITE_LIVE_PATH + '/worker.js');
    worker = engine;
    const idleMs = 20 * 60 * 1000;
    let lastActive = Date.now();
    const failed = 'Unable to run the demo. Check your connection and use an up-to-date browser.';
    const timer = setInterval(() => {
      if (Date.now() - lastActive >= idleMs) stop('Your demo was cleared after 20 minutes of inactivity.');
    }, 10000);
    const startup = setTimeout(() => stop(failed), 120000);
    function active() {
      if (Date.now() - lastActive >= idleMs) stop('Your demo session expired.');
      lastActive = Date.now();
    }
    function stop(reason: string) {
      if (!worker) return;
      worker = undefined;
      engine.terminate();
      clearInterval(timer);
      clearTimeout(startup);
      window.removeEventListener('pointerdown', active);
      window.removeEventListener('keydown', active);
      document.removeEventListener('visibilitychange', checkIdle);
      for (const request of pending.values()) request.reject(new Error(reason));
      pending.clear();
      reject(new Error(reason));
      onStop(reason);
    }
    function checkIdle() {
      if (!document.hidden && Date.now() - lastActive >= idleMs) stop('Your demo session expired.');
    }
    window.addEventListener('pointerdown', active);
    window.addEventListener('keydown', active);
    document.addEventListener('visibilitychange', checkIdle);
    window.addEventListener('pagehide', () => stop('The demo has ended.'), { once: true });
    window.addEventListener('pageshow', event => { if (event.persisted) location.reload(); });
    engine.onerror = () => stop(failed);
    engine.onmessage = ({ data }) => {
      if (data.failed) return stop(failed);
      if (data.percent !== undefined) return progress(data.percent);
      if (data.ready) {
        clearTimeout(startup);
        resolve();
        return;
      }
      const request = pending.get(data.id);
      if (!request) return;
      pending.delete(data.id);
      request.resolve(new Response(data.body, {
        status: data.status, headers: { 'Content-Type': data.type || 'application/json' },
      }));
    };
  });
}

export async function liveRequest(path: string, init: RequestInit): Promise<Response> {
  const engine = worker;
  if (!engine) throw new Error('Demo unavailable. Reload to start again.');
  if (pending.size >= 16) throw new Error('Demo is busy. Try again shortly.');
  const id = ++requestID;
  const signal = init.signal;
  const abort = () => {
    pending.get(id)?.reject(new DOMException('Cancelled', 'AbortError'));
    pending.delete(id);
  };
  try {
    return await new Promise<Response>((resolve, reject) => {
      pending.set(id, { resolve, reject });
      if (signal?.aborted) return abort();
      signal?.addEventListener('abort', abort, { once: true });
      engine.postMessage({
        id, path, method: init.method || 'GET', body: init.body || '',
        authorization: new Headers(init.headers).get('Authorization') || '',
      });
    });
  } finally {
    signal?.removeEventListener('abort', abort);
    pending.delete(id);
  }
}
