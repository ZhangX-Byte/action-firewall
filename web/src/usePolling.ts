import { useCallback, useEffect, useRef, useState } from 'react';
import { ApiError } from './api';

// Calls load again and again while next returns a delay. next gets the time in
// which key has not changed, so a caller can slow down and stop. An empty key
// switches polling off. Nothing is loaded while the tab is hidden.
export function usePolling(key: string, next: (idle: number) => number | undefined, load: () => Promise<unknown>) {
  const [turn, setTurn] = useState(0);
  const [status, setStatus] = useState<'ok' | 'failing' | 'stopped'>('ok');
  const since = useRef({ key: '', at: 0 });
  const soon = useRef(false);
  const latest = useRef({ next, load });
  latest.current = { next, load };

  useEffect(() => {
    if (since.current.key !== key) since.current = { key, at: Date.now() };
    if (!key) return setStatus('ok');
    const delay = latest.current.next(Date.now() - since.current.at);
    if (delay === undefined) return setStatus('stopped');
    const wait = soon.current ? 0 : delay;
    soon.current = false;
    let active = true;
    const timer = window.setTimeout(async () => {
      if (document.hidden) return; // resumed below
      try {
        await latest.current.load();
        if (active) setStatus('ok');
      } catch (e) {
        if (!active) return;
        // Signed out, or the action does not exist here: asking again is useless.
        if (e instanceof ApiError && [401, 403, 404].includes(e.status)) return setStatus('stopped');
        setStatus('failing');
      }
      if (active) setTurn(n => n + 1);
    }, wait);
    return () => { active = false; window.clearTimeout(timer); };
  }, [key, turn]);

  // Loads at once and starts over.
  const resume = useCallback(() => {
    since.current.at = Date.now();
    soon.current = true;
    setStatus('ok');
    setTurn(n => n + 1);
  }, []);

  useEffect(() => {
    if (!key) return;
    const onVisible = () => { if (!document.hidden) resume(); };
    document.addEventListener('visibilitychange', onVisible);
    return () => document.removeEventListener('visibilitychange', onVisible);
  }, [key, resume]);

  return { status, resume };
}
