import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { api, ApiError, endsSession, onTokenRefused } from './api';
import { useI18n, type Messages } from './i18n';
import { getStoredToken, isCurrentAccount, setStoredToken } from './session';
import { finishSignIn, hasAnswer, noteSignedOut } from './signin';
import { endWorkspace } from './workspace';
import type { MetaResponse } from './types';

// What went wrong with a sign-in, in the words of the sign-in page.
export function explainSignIn(e: unknown, t: Messages): string {
  if (!(e instanceof ApiError)) return t.login.unreachable;
  return (t.login.failures as Record<string, string>)[e.code] || (e.status === 401 ? t.login.refused : e.message);
}

type Bootstrap = Awaited<ReturnType<typeof api.demoBootstrap>>;
interface AuthContextValue {
  demo?: Bootstrap;
  token: string;
  meta: MetaResponse | null;
  started: boolean; // it is known whether this tab was signed in already
  loading: boolean;
  error: string;
  login: (token: string) => Promise<void>;
  switchDemoRole: (roleId: string, tenantId?: string) => Promise<void>;
  logout: () => void;
  refreshMeta: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const { t } = useI18n();
  const tRef = useRef(t);
  tRef.current = t;
  const [demo, setDemo] = useState<Bootstrap>();
  const [token, setToken] = useState('');
  const [meta, setMeta] = useState<MetaResponse | null>(null);
  const [started, setStarted] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const sequence = useRef(0);
  const workspaceRef = useRef<string>('');

  useEffect(() => {
    workspaceRef.current = meta?.demo_workspace || '';
  }, [meta?.demo_workspace, meta?.demo_workspaces]);

  // Bootstrap is the only public probe. A production 404 leaves the manual
  // login intact. Even a demo session must authenticate to read metadata.
  const connect = useCallback(async (mode: 'start' | 'login' | 'role' | 'refresh', value = '', tenantId?: string) => {
    if (mode === 'refresh' && !isCurrentAccount(value)) return;
    const id = ++sequence.current;
    if (mode === 'login' || mode === 'role') {
      endWorkspace();
      setToken('');
      setMeta(null);
      setStoredToken('');
    }
    setLoading(true);
    setError('');
    try {
      const back = mode === 'start' && hasAnswer();
      let key = back ? await finishSignIn() : mode === 'start' ? getStoredToken() : value.trim();
      if (id !== sequence.current) return;
      if (mode === 'role') {
        const ws = tenantId || workspaceRef.current || undefined;
        key = (await api.demoSession(value, ws)).token;
        if (id !== sequence.current) return;
      }
      let info: MetaResponse | undefined;
      if (key) {
        try {
          info = await api.meta(key);
        } catch (e) {
          if (back || mode !== 'start' || !(e instanceof ApiError && e.status === 401)) throw e;
          if (id !== sequence.current) return;
          setStoredToken('');
        }
      }
      if (mode === 'start' && (!info || info.demo_mode)) {
        const boot = await api.demoBootstrap().catch(e => {
          if (e instanceof ApiError && e.status === 404) return null;
          throw e;
        });
        if (id !== sequence.current) return;
        setDemo(boot?.demo_mode === true ? boot : undefined);
        if (!info) {
          if (boot?.demo_mode !== true || back) return;
          const workspace = boot.default_tenant || boot.workspaces?.[0]?.id;
          const admin = boot.roles?.find(role => role.id === 'platform_admin' && role.workspace === workspace);
          key = (await api.demoSession(admin?.id || boot.default_role, workspace)).token;
          if (id !== sequence.current) return;
          info = await api.meta(key);
          if (!info.demo_mode) return;
        }
        // Old demo sessions belong to separate tenants. Ask for a fresh
        // selection instead of silently carrying privileges to the company.
        if (info.demo_workspace && boot?.workspaces && !boot.workspaces.some(ws => ws.id === info?.demo_workspace)) {
          setStoredToken('');
          return;
        }
      }
      if (id !== sequence.current) return;
      if (!info) return setError(tRef.current.login.tokenRequired);
      setStoredToken(key);
      setToken(key);
      setMeta(info);
    } catch (e) {
      if (id === sequence.current) {
        setError(explainSignIn(e, tRef.current));
        if (e instanceof ApiError && e.status === 401 && mode === 'login') {
          setToken('');
          setStoredToken('');
          setMeta(null);
        }
      }
    } finally {
      if (id === sequence.current) {
        setLoading(false);
        setStarted(true);
      }
    }
  }, []);

  // The token of an identity provider lives for minutes. Without this every page would
  // go on showing old data next to errors.
  useEffect(() => {
    onTokenRefused((used) => {
      if (!endsSession(token, used)) return;
      sequence.current++;
      endWorkspace();
      setLoading(false);
      setToken('');
      setMeta(null);
      setStoredToken('');
      setError(tRef.current.errors.unauthorized);
    });
    return () => onTokenRefused(() => {});
  }, [token]);

  useEffect(() => {
    void connect('start');
    return () => { sequence.current++; };
  }, [connect]);

  const login = useCallback((key: string) => connect('login', key), [connect]);
  const switchDemoRole = useCallback((id: string, tenantId?: string) => connect('role', id, tenantId), [connect]);
  const refreshMeta = useCallback(() => connect('refresh', token), [connect, token]);
  const logout = useCallback(() => {
    if (meta?.approver?.issuer) noteSignedOut();
    sequence.current++;
    endWorkspace();
    setLoading(false);
    setToken('');
    setMeta(null);
    setError('');
    setStoredToken('');
  }, [meta]);

  return (
    <AuthContext.Provider value={{ demo, token, meta, started, loading, error, login, switchDemoRole, logout, refreshMeta }}>
      {children}
    </AuthContext.Provider>
  );
}

// Only the synthetic demo directory defines translated display names. An
// identically named production account must keep its authenticated ID.
export function useDisplayPerson() {
  const demo = useContext(AuthContext)?.meta?.demo_mode === true;
  const { roleLabel } = useI18n();
  return (id: string) => demo ? roleLabel(id, id) : id;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
