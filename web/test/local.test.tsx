import assert from 'node:assert/strict';
import { test } from 'node:test';
import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router-dom';
import { I18nProvider, type Lang } from '../src/i18n';
import { LOCAL_I18N } from '../src/i18n/local';
import { LocalApp, reminderFromRecord } from '../src/local/LocalApp';

test('proxy-only and Hook-linked records seed the same connection reminder', () => {
  const target = {binding:'mcpb_1', tool:'WriteEntry'};
  const proxy = reminderFromRecord({...target, source:'mcp-proxy', project_id:'mcp_mcpb_1'}, 'New');
  const hook = reminderFromRecord({...target, source:'codex', project_id:'proj_1', action_type:'mcp', path:'local.txt'}, 'New');
  assert.deepEqual(proxy, hook);
  assert.equal(proxy.mcp_binding_id, target.binding);
  assert.deepEqual(proxy.tools, ['WriteEntry']);
  assert.equal(proxy.project_id, '');
  assert.deepEqual(proxy.sources, []);
  assert.deepEqual(proxy.action_types, []);
  assert.equal(proxy.path_pattern, '');
  const file = reminderFromRecord({source:'codex', project_id:'proj_1', action_type:'file_edit', path:'local.txt'}, 'New');
  assert.equal(file.project_id, 'proj_1');
  assert.equal(file.path_pattern, 'local.txt');
  assert.deepEqual(file.sources, ['codex']);
});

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
