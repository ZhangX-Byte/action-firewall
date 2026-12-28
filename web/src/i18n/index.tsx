import { Globe } from 'lucide-react';
import { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { en, type Messages } from './en';

export type { Messages };
export type Lang = 'en' | 'zh' | 'ja' | 'ko';
export const LANG_STORAGE_KEY = 'action_firewall_lang';

const LANG_ORDER: Lang[] = ['en', 'zh', 'ja', 'ko'];

const LANG_OPTIONS: Array<{ value: Lang; label: string }> = [
  { value: 'en', label: 'EN' },
  { value: 'zh', label: '中文' },
  { value: 'ja', label: '日本語' },
  { value: 'ko', label: '한국어' },
];

const HTML_LANG: Record<Lang, string> = {
  en: 'en',
  zh: 'zh-CN',
  ja: 'ja',
  ko: 'ko',
};

function parseLangValue(raw: string | null | undefined): Lang | null {
  if (!raw) return null;
  const v = raw.trim().toLowerCase();
  if (v === 'zh' || v.startsWith('zh-')) return 'zh';
  if (v === 'ja' || v.startsWith('ja-')) return 'ja';
  if (v === 'ko' || v.startsWith('ko-')) return 'ko';
  if (v === 'en' || v.startsWith('en-')) return 'en';
  return null;
}

function readLangFromURL(): Lang | null {
  try {
    // 1. Standard query string (?lang=ja) e.g. /demo/?lang=ja#/playground
    const searchParam = new URLSearchParams(window.location.search).get('lang');
    const fromSearch = parseLangValue(searchParam);
    if (fromSearch) return fromSearch;

    // 2. Hash route query string e.g. /demo/#/inbox?lang=ko
    const hash = window.location.hash || '';
    const qIdx = hash.indexOf('?');
    if (qIdx >= 0) {
      const hashParam = new URLSearchParams(hash.slice(qIdx + 1)).get('lang');
      const fromHash = parseLangValue(hashParam);
      if (fromHash) return fromHash;
    }
  } catch {
    // ignore URL parsing errors
  }
  return null;
}

function readStoredLang(): Lang | null {
  try {
    return parseLangValue(localStorage.getItem(LANG_STORAGE_KEY));
  } catch {
    return null;
  }
}

function saveLang(lang: Lang): void {
  try {
    localStorage.setItem(LANG_STORAGE_KEY, lang);
  } catch {
    // ignore storage errors
  }
}

export function detectInitialLang(): Lang {
  const fromUrl = readLangFromURL();
  if (fromUrl) {
    saveLang(fromUrl);
    return fromUrl;
  }
  const fromStorage = readStoredLang();
  if (fromStorage) return fromStorage;
  try {
    const candidates = navigator.languages?.length ? navigator.languages : [navigator.language];
    for (const item of candidates) {
      const parsed = parseLangValue(item);
      if (parsed) return parsed;
    }
  } catch {
    // ignore navigator errors
  }
  return 'en';
}

const DICTIONARIES: Partial<Record<Lang, Messages>> = { en };

async function loadDictionary(lang: Lang): Promise<Messages> {
  const cached = DICTIONARIES[lang];
  if (cached) return cached;
  const dictionary = await (
    lang === 'zh'
      ? import('./zh').then((module) => module.zh)
      : lang === 'ja'
        ? import('./ja').then((module) => module.ja)
        : import('./ko').then((module) => module.ko)
  );
  DICTIONARIES[lang] = dictionary;
  return dictionary;
}

export function startupMessages() {
  const lang = detectInitialLang();
  document.documentElement.lang = HTML_LANG[lang];
  return (DICTIONARIES[lang] || en).startup;
}

export async function loadStartupMessages() {
  const lang = detectInitialLang();
  document.documentElement.lang = HTML_LANG[lang];
  return (await loadDictionary(lang)).startup;
}

// Replaces {name} in a message. Word order differs too much between the
// languages to join fragments around a value.
export function fill(message: string, values: Record<string, string | number>): string {
  return message.replace(/\{(\w+)\}/g, (all, name: string) => (name in values ? String(values[name]) : all));
}

interface I18nContextValue {
  lang: Lang;
  t: Messages;
  setLang: (next: Lang) => void;
  toggleLang: () => void;
  roleLabel: (roleId: string, fallback: string) => string;
  workspaceShort: (workspaceId: string, fallback: string) => string;
  workspaceFull: (workspaceId: string, fallback: string) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

export function I18nProvider({ children }: { children: React.ReactNode }) {
  const [lang, setLangState] = useState<Lang>(detectInitialLang);
  const [messages, setMessages] = useState<Messages>(() => DICTIONARIES[lang] || en);

  useEffect(() => {
    document.documentElement.lang = HTML_LANG[lang];
    let current = true;
    void loadDictionary(lang).then((next) => {
      if (current) setMessages(next);
    });
    return () => { current = false; };
  }, [lang]);

  const setLang = useCallback((next: Lang) => {
    saveLang(next);
    setLangState(next);
  }, []);

  const toggleLang = useCallback(() => {
    setLangState((prev) => {
      const next = LANG_ORDER[(LANG_ORDER.indexOf(prev) + 1) % LANG_ORDER.length];
      saveLang(next);
      return next;
    });
  }, []);

  const t = messages;

  const roleLabel = useCallback(
    (roleId: string, fallback: string) => {
      const map = t.roles as Record<string, string>;
      return map[roleId] || fallback;
    },
    [t],
  );

  const workspaceShort = useCallback(
    (workspaceId: string, fallback: string) => {
      if (workspaceId === 'tenant_company') return t.workspaces.company;
      if (workspaceId === 'tenant_engineering') return t.workspaces.engineeringShort;
      if (workspaceId === 'tenant_commerce') return t.workspaces.commerceShort;
      return fallback.split(' ')[0] || fallback;
    },
    [t],
  );

  const workspaceFull = useCallback(
    (workspaceId: string, fallback: string) => {
      if (workspaceId === 'tenant_company') return t.workspaces.company;
      if (workspaceId === 'tenant_engineering') return t.workspaces.engineeringFull;
      if (workspaceId === 'tenant_commerce') return t.workspaces.commerceFull;
      return fallback;
    },
    [t],
  );

  return (
    <I18nContext.Provider value={{ lang, t, setLang, toggleLang, roleLabel, workspaceShort, workspaceFull }}>
      {children}
    </I18nContext.Provider>
  );
}

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) throw new Error('useI18n must be used inside I18nProvider');
  return ctx;
}

export function LangToggle() {
  const { lang, setLang, t } = useI18n();
  return (
    <label title={t.common.languageToggleAria} className="relative inline-flex h-[32px] shrink-0 items-center rounded-md border border-border bg-white text-slate-700 transition-colors hover:border-slate-300 hover:bg-slate-50">
      <Globe className="pointer-events-none absolute left-2 h-3.5 w-3.5 text-slate-500" aria-hidden="true" />
      <select
        aria-label={t.common.languageToggleAria}
        value={lang}
        onChange={(e) => {
          const parsed = parseLangValue(e.target.value);
          if (parsed) setLang(parsed);
        }}
        className="cursor-pointer appearance-none rounded-md bg-transparent py-1 pl-7 pr-5 text-xs font-medium text-slate-900 [field-sizing:content]"
      >
        {LANG_OPTIONS.map((opt) => (
          <option key={opt.value} value={opt.value}>
            {opt.label}
          </option>
        ))}
      </select>
      <span aria-hidden="true" className="pointer-events-none absolute right-2 h-1.5 w-1.5 -translate-y-0.5 rotate-45 border-b border-r border-slate-400" />
    </label>
  );
}
