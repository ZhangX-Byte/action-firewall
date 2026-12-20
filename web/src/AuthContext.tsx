import { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { api, ApiError, getStoredToken, setStoredToken } from './api';
import type { MetaResponse } from './types';

interface AuthContextValue {
  token: string;
  meta: MetaResponse | null;
  loading: boolean;
  error: string;
  login: (token: string) => Promise<void>;
  switchDemoRole: (roleId: string) => Promise<void>;
  tryDemoMode: () => Promise<void>;
  logout: () => void;
  refreshMeta: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [token, setToken] = useState<string>(() => getStoredToken());
  const [meta, setMeta] = useState<MetaResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(Boolean(getStoredToken()));
  const [error, setError] = useState<string>('');

  const fetchMeta = useCallback(async (tok: string) => {
    setLoading(true);
    setError('');
    try {
      const m = await api.meta(tok);
      setToken(tok);
      setStoredToken(tok);
      setMeta(m);
    } catch (e) {
      const msg = e instanceof ApiError ? e.message : 'Unable to reach Action Firewall';
      setError(msg);
      if (e instanceof ApiError && e.status === 401) {
        setToken('');
        setStoredToken('');
        setMeta(null);
      }
      throw e;
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (token && !meta) {
      fetchMeta(token).catch(() => {});
    } else if (!token) {
      setLoading(false);
    }
  }, [token, meta, fetchMeta]);

  const login = useCallback(
    async (nextToken: string) => {
      const cleaned = nextToken.trim();
      if (!cleaned) {
        setError('Bearer token is required');
        return;
      }
      await fetchMeta(cleaned);
    },
    [fetchMeta],
  );

  const switchDemoRole = useCallback(
    async (roleId: string) => {
      try {
        const sess = await api.demoSession(roleId);
        await fetchMeta(sess.token);
      } catch {
        setError('Server is not running in demo_mode. Please enter an Approver Bearer Token.');
      }
    },
    [fetchMeta],
  );

  const tryDemoMode = useCallback(async () => {
    await switchDemoRole('platform_admin');
  }, [switchDemoRole]);

  const logout = useCallback(() => {
    setToken('');
    setMeta(null);
    setError('');
    setStoredToken('');
  }, []);

  const refreshMeta = useCallback(async () => {
    if (token) await fetchMeta(token);
  }, [token, fetchMeta]);

  return (
    <AuthContext.Provider value={{ token, meta, loading, error, login, switchDemoRole, tryDemoMode, logout, refreshMeta }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
