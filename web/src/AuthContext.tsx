import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { demoLaunch } from './demoLaunch';
import { isLive } from './live';
import { api, ApiError, endsSession, onTokenRefused } from './api';
import { useI18n, type Messages } from './i18n';
import { getStoredToken, setStoredToken } from './session';
import { finishSignIn, hasAnswer, noteSignedOut } from './signin';
import type { MetaResponse } from './types';

// What went wrong with a sign-in, in the words of the sign-in page.
export function explainSignIn(e: unknown, t: Messages): string {
  if (!(e instanceof ApiError)) return t.login.unreachable;
  return (t.login.failures as Record<string, string>)[e.code] || (e.status === 401 ? t.login.refused : e.message);
}

interface AuthContextValue {
  token: string;
  meta: MetaResponse | null;
  started: boolean; // it is known whether this tab was signed in already
  loading: boolean;
  error: string;
  login: (token: string) => Promise<void>;
  switchDemoRole: (roleId: string, tenantId?: string) => Promise<void>;
  switchDemoWorkspace: (tenantId: string) => Promise<void>;
  logout: () => void;
  refreshMeta: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const { t } = useI18n();
  const tRef = useRef(t);
  tRef.current = t;
  const [token, setToken] = useState('');
  const [meta, setMeta] = useState<MetaResponse | null>(null);
  const [started, setStarted] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const sequence = useRef(0);
  const workspaceRef = useRef<string>('');
  const workspacesRef = useRef<MetaResponse['demo_workspaces']>(undefined);

  useEffect(() => {
    workspaceRef.current = meta?.demo_workspace || '';
    workspacesRef.current = meta?.demo_workspaces;
  }, [meta?.demo_workspace, meta?.demo_workspaces]);

  // Bootstrap is the only public probe. A production 404 leaves the manual
  // login intact. Even a demo session must authenticate to read metadata.
  const connect = useCallback(async (mode: 'start' | 'login' | 'role', value = '', tenantId?: string) => {
    const id = ++sequence.current;
    setLoading(true);
    setError('');
    try {
      const back = mode === 'start' && hasAnswer();
      let key = back ? await finishSignIn() : mode === 'start' ? getStoredToken() : value.trim();
      if (mode === 'role') {
        const ws = tenantId || workspaceRef.current || undefined;
        key = (await api.demoSession(value, ws)).token;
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
      if (!info && mode === 'start') {
        const boot = await api.demoBootstrap().catch(e => {
          if (e instanceof ApiError && e.status === 404) return null;
          throw e;
        });
        if (boot?.demo_mode !== true || id !== sequence.current) return;
        const launch = isLive ? demoLaunch(window.location.hash) : undefined;
        const workspace = launch && boot.workspaces?.find(w => w.id === launch.workspace);
        key = (await api.demoSession(workspace?.default_role ?? boot.default_role, workspace?.id ?? boot.default_tenant)).token;
        info = await api.meta(key);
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
  const switchDemoWorkspace = useCallback((tenantId: string) => {
    const targetWs = workspacesRef.current?.find(w => w.id === tenantId);
    const defaultRole = targetWs?.default_role || (tenantId === 'tenant_commerce' ? 'finance_reviewer' : 'user_alice');
    return connect('role', defaultRole, tenantId);
  }, [connect]);
  const refreshMeta = useCallback(() => login(token), [login, token]);
  const logout = useCallback(() => {
    if (meta?.approver?.issuer) noteSignedOut();
    sequence.current++;
    setLoading(false);
    setToken('');
    setMeta(null);
    setError('');
    setStoredToken('');
  }, [meta]);

  return (
    <AuthContext.Provider value={{ token, meta, started, loading, error, login, switchDemoRole, switchDemoWorkspace, logout, refreshMeta }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
