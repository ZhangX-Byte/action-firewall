import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { api, ApiError, getStoredToken, setStoredToken } from './api';
import type { MetaResponse } from './types';

interface AuthContextValue {
  token: string;
  meta: MetaResponse | null;
  loading: boolean;
  error: string;
  login: (token: string) => Promise<void>;
  switchDemoRole: (roleId: string) => Promise<void>;
  logout: () => void;
  refreshMeta: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [token, setToken] = useState('');
  const [meta, setMeta] = useState<MetaResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const sequence = useRef(0);

  // Bootstrap is the only public probe. A production 404 leaves the manual
  // login intact. Even a demo session must authenticate to read metadata.
  const connect = useCallback(async (mode: 'start' | 'login' | 'role', value = '') => {
    const id = ++sequence.current;
    setLoading(true);
    setError('');
    try {
      let key = mode === 'start' ? getStoredToken() : value.trim();
      if (mode === 'role') key = (await api.demoSession(value)).token;
      let info: MetaResponse | undefined;
      if (key) {
        try {
          info = await api.meta(key);
        } catch (e) {
          if (mode !== 'start' || !(e instanceof ApiError && e.status === 401)) throw e;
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
        key = (await api.demoSession(boot.default_role)).token;
        info = await api.meta(key);
      }
      if (id !== sequence.current) return;
      if (!info) return setError('Bearer token is required');
      setStoredToken(key);
      setToken(key);
      setMeta(info);
    } catch (e) {
      if (id === sequence.current) {
        setError(e instanceof ApiError ? e.message : 'Unable to reach Action Firewall');
        if (e instanceof ApiError && e.status === 401 && mode === 'login') {
          setToken('');
          setStoredToken('');
          setMeta(null);
        }
      }
    } finally {
      if (id === sequence.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    void connect('start');
    return () => { sequence.current++; };
  }, [connect]);

  const login = useCallback((key: string) => connect('login', key), [connect]);
  const switchDemoRole = useCallback((id: string) => connect('role', id), [connect]);
  const refreshMeta = useCallback(() => login(token), [login, token]);
  const logout = useCallback(() => {
    sequence.current++;
    setLoading(false);
    setToken('');
    setMeta(null);
    setError('');
    setStoredToken('');
  }, []);

  return (
    <AuthContext.Provider value={{ token, meta, loading, error, login, switchDemoRole, logout, refreshMeta }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
