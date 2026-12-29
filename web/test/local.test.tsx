import assert from 'node:assert/strict';
import { test } from 'node:test';
import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router-dom';
import { I18nProvider, type Lang } from '../src/i18n';
import { LOCAL_I18N } from '../src/i18n/local';
import { LocalApp } from '../src/local/LocalApp';

test('all 4 personal local mode locales (en, zh, ja, ko) define non-empty strings across all keys', () => {
  const walk = (base: unknown, cur: unknown, path: string): void => {
    assert.ok(base && typeof base === 'object', `expected base object at ${path}`);
    assert.ok(cur && typeof cur === 'object', `expected locale object at ${path}`);
    const baseObj = base as Record<string, unknown>;
    const curObj = cur as Record<string, unknown>;
    assert.deepEqual(Object.keys(curObj).sort(), Object.keys(baseObj).sort(), `key mismatch at ${path}`);
    for (const [k, v] of Object.entries(baseObj)) {
      const next = `${path}.${k}`;
      if (typeof v === 'string') {
        assert.equal(typeof curObj[k], 'string', `expected string at ${next}`);
        assert.ok((curObj[k] as string).trim().length > 0, `empty translation at ${next}`);
      } else {
        walk(v, curObj[k], next);
      }
    }
  };
  for (const lang of ['en', 'zh', 'ja', 'ko'] as const) {
    walk(LOCAL_I18N.en, LOCAL_I18N[lang], lang);
  }
});

test('LocalApp renders cleanly across all 4 locales with zero demo controls', () => {
  for (const lang of ['en', 'zh', 'ja', 'ko'] as Lang[]) {
    Object.assign(globalThis, { localStorage: { getItem: () => lang, setItem: () => undefined } });
    const html = renderToStaticMarkup(
      <MemoryRouter initialEntries={['/local/records']}>
        <I18nProvider>
          <LocalApp version="1.7.0" />
        </I18nProvider>
      </MemoryRouter>,
    );
    assert.ok(html.length > 0);
    assert.ok(!html.includes('demo-bar'), `LocalApp must not include demo-bar (${lang})`);
  }
});
