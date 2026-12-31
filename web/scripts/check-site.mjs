import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { JSDOM, VirtualConsole } from 'jsdom';

const out = process.argv[2];
for (const file of ['product-direction-review.md', 'ui-ux-review.md']) {
  assert(!existsSync(join(out, file)), `Internal review in public site: ${file}`);
}
const read = name => readFileSync(join(out, name), 'utf8');
const primary = 'https://insight-into.life/';
const mirror = 'https://zhangx-byte.github.io/action-firewall/';
const locales = { en: 'en', zh: 'zh-CN', ja: 'ja', ko: 'ko' };
const route = (lang, topic) => (lang === 'en' ? '' : lang + '/') + topic;
const sitemap = new JSDOM(read('sitemap.xml'), {contentType:'application/xml'}).window.document;
const urls = new Set([...sitemap.querySelectorAll('loc')].map(el => el.textContent));
const topics = ['', 'local/', 'connect/', 'skill/', 'mcp/', 'rules/', 'review/', 'audit/'];
assert.equal(urls.size, Object.keys(locales).length * topics.length + 1);
assert(urls.has(primary + 'demo/'));
assert(!read('demo/index.html').includes('analytics.js'));
const pages = new Map();

// Exercise the generated HTML, including deep links from translated guides.
// Mock the clipboard: these are command examples, never executed by this test.
async function checkHome(window, lang) {
  const doc = window.document;
  const $ = selector => doc.querySelector(selector);
  const click = selector => $(selector).click();
  const selectHash = hash => {
    window.history.replaceState(null, '', '#' + hash);
    window.dispatchEvent(new window.HashChangeEvent('hashchange'));
    assert(!doc.getElementById(hash).closest('[hidden], details:not([open])'), hash);
  };
  let copied;
  Object.defineProperty(window.navigator, 'clipboard', { value: { writeText: async text => { copied = text; } } });
  async function copy(group) {
    copied = null;
    click(`[data-copy-group="${group}"]`);
    await Promise.resolve();
    assert(copied, group);
    return copied;
  }
  assert.equal($('.start-path:not([hidden])').id, 'local');
  assert.equal($('.release-pill').href, 'https://github.com/ZhangX-Byte/action-firewall/releases/tag/v2.0.0');
  assert.equal($('.nav-demo').hash, '#/records');
  assert.equal($('.hero-actions .btn-primary').hash, '#install');
  assert.equal($('.hero-actions .btn-secondary').href, mirror + 'demo/#/records');
  assert.equal($('.hero-actions .btn-ghost').hash, '#deployment');
  assert.equal($('.start-choice code').textContent, 'action-firewall version');
  assert($('#install [data-code-group="install"]').compareDocumentPosition($('.start-tabs')) & window.Node.DOCUMENT_POSITION_FOLLOWING);
  assert.equal($('#activity-remind').getAttribute('aria-controls'), 'activity-result');
  const first = $('#activity-result').textContent;
  assert(first && $('#activity-source').textContent === 'Claude Code');
  assert.equal($('#activity-symbol').getAttribute('href'), '#bell');
  click('#activity-remind');
  assert.notEqual($('#activity-result').textContent, first);
  assert.equal($('#activity-symbol').getAttribute('href'), '#history');
  click('#activity-remind');
  assert.equal($('#activity-next').hash, '#install');
  // Follow the exact selection into the setup or detailed policy preview.
  const follow = () => {
    const link = $('#activity-next');
    link.addEventListener('click', event => event.preventDefault(), {once: true});
    link.click();
    selectHash(link.hash.slice(1));
  };
  for (const key of ['mcp', 'ci']) {
    click('#trace-' + key);
    assert.equal($('#activity-panel').getAttribute('aria-labelledby'), 'trace-' + key);
    assert.equal($('#activity-source').textContent, key === 'mcp' ? 'Codex' : 'CI');
    for (const checked of [true, false]) {
      if (!checked) click('#activity-remind');
      const outcome = key === 'ci' ? (checked ? 'approve' : 'deny') : (checked ? 'deny' : 'history');
      assert.equal($('#activity-symbol').getAttribute('href'), '#' + outcome);
      assert($('#activity-result').textContent && $('#activity-outcome').textContent);
      follow();
      if (key === 'ci') {
        assert.equal($('#pg-ci').hidden, false);
        assert($('#ci-sensitive').checked && $('#ci-ai').checked);
        assert.equal($('#ci-passed').checked, checked);
        assert.equal($('#preview-decision').dataset.tone, outcome);
      } else {
        const mode = checked ? 'deny' : 'observe';
        assert.equal(window.location.hash, '#install');
        assert(!$('#existing').hidden);
        assert.equal(await copy('quick-discover'), 'action-firewall mcp discover codex');
        selectHash('connect');
        for (const group of ['proxy-plan', 'probe', 'attach']) {
          assert((await copy(group)).includes('ledger_write=' + mode));
        }
      }
    }
  }
  click('#trace-file');
  assert.equal($('#activity-result').textContent, first);
  follow();
  assert(!$('#local').hidden);
  click('[data-proxy-mode="notify"]');
  selectHash('install');
  for (const id of ['existing', 'skill', 'local']) {
    const active = $('.start-tabs [aria-selected="true"]');
    active.dispatchEvent(new window.KeyboardEvent('keydown', {key: 'ArrowRight', bubbles: true}));
    const next = $('.start-tabs [aria-selected="true"]');
    assert.equal(next, doc.activeElement);
    assert.equal(next.getAttribute('aria-controls'), id);
    assert.equal(window.location.hash, '#' + id);
    assert(next.querySelector('strong').textContent && next.querySelector('span').textContent);
    assert.equal(doc.querySelectorAll('.start-path:not([hidden])').length, 1);
    assert.equal($('.start-path:not([hidden])').id, id);
  }
  selectHash('quickstart');
  assert(!$('#quickstart').closest('[role="tabpanel"]'));
  assert.equal($('#run-demo').open, false);
  assert.deepEqual([...doc.querySelectorAll('#quickstart a[href*="demo/"]')].map(a => a.href),
    ['records', 'alerts', 'inbox'].map(page => mirror + 'demo/#/' + page));
  assert.equal(doc.querySelectorAll('.catalog-history').length, 4);
  for (const link of doc.querySelectorAll('.catalog-history')) {
    assert.equal(link.hash, '#/records?tool_name=' + link.closest('article').dataset.tool);
  }
  for (const client of ['codex', 'claude-code']) {
    click(`[data-hook="${client}"]`);
    const query = client === 'codex' ? '?hook=codex' : '';
    assert.equal(window.location.search, query);
    assert.equal($('#local .first-result a').href, mirror + route(lang, 'local/') + query + '#reminder');
    const opts = `--client ${client} --project . --tools file`;
    assert.equal(await copy('hook-plan'), 'action-firewall hooks plan ' + opts);
    assert.equal(await copy('hook-status'), `action-firewall hooks status --client ${client} --project .`);
    assert($('#hook-session').textContent.includes(client === 'codex' ? 'Codex' : 'Claude Code'));
  }
  assert($('#local').textContent.includes('To apply, re-run with:'));
  assert(!$('#local').textContent.includes('DIGEST'));
  assert.equal($('#local .first-result a').hash, '#reminder');
  assert.equal(await copy('personal'), 'action-firewall local');
  selectHash('install-source');
  assert.match(await copy('install'), /make build-full/);
  selectHash('skill');
  assert.equal(await copy('skill-install'), 'action-firewall init --client codex --lang ' + lang);
  const { skill } = window.AF_I18N[lang];
  const starter = await copy('skill-start');
  assert.equal(starter, '$action-firewall ' + skill.start);
  const prompts = new Set();
  const results = new Set();
  for (const intent of ['record', 'approve', 'block', 'notify']) {
    click(`[data-intent="${intent}"]`);
    const example = await copy('skill-example');
    assert.equal(example, '$action-firewall ' + skill[intent].prompt);
    assert.equal(await copy('skill-start'), starter);
    assert.equal($('#skill-condition').textContent, skill[intent].condition);
    assert.equal($('#skill-outcome').textContent, skill[intent].result);
    prompts.add(example);
    results.add($('#skill-outcome').textContent);
  }
  assert.equal(prompts.size, 4);
  assert.equal(results.size, 4);
  selectHash('qs-docker');
  assert.equal(window.location.hash, '#qs-docker');
  assert($('#run-demo').open);
  assert.match(await copy('quickstart'), /docker compose up/);
  assert.equal($('#install-source').hidden, false);
  for (const hash of ['local', 'quickstart', 'custom', 'how', 'deployment', 'int-ci']) selectHash(hash);
  const outcomes = new Set();
  for (const choice of ['record', 'notify', 'approve', 'deny']) {
    click(`[data-compare="${choice}"]`);
    outcomes.add($('#compare-title').textContent);
    for (const field of ['text', 'history', 'scope']) assert($('#compare-' + field).textContent.trim());
  }
  assert.equal(outcomes.size, 4);
  assert.equal($('#proxy-setup').hidden, false);
  assert.equal(doc.querySelectorAll('[data-client]').length, 6);
  assert.equal(doc.querySelectorAll('[data-discover]').length, 6);
  for (const button of doc.querySelectorAll('[data-client]')) {
    const profile = button.dataset.client === 'claudecode' ? 'claude-code' : button.dataset.client;
    click(`[data-discover="${button.dataset.client}"]`);
    assert.equal(button.getAttribute('aria-pressed'), 'true');
    assert.equal(await copy('quick-discover'), `action-firewall mcp discover ${profile}`);
    assert.equal(await copy('discover'), `action-firewall mcp discover ${profile}`);
    assert.equal(await copy('tools'), `action-firewall mcp discover ${profile} --probe ledger`);
    const plan = `action-firewall mcp plan ${profile} --server ledger --tool ledger_write=notify`;
    assert.equal(await copy('proxy-plan'), plan);
    selectHash('proxy-apply');
    assert.equal(await copy('probe'), plan + ' --probe');
    assert.equal(await copy('proxy-local'), 'action-firewall local');
    selectHash('proxy-undo');
    assert.equal(await copy('detach'), `action-firewall mcp detach ${profile} --server ledger --apply`);
    assert.equal($('#skill-command').textContent, `action-firewall init --client ${profile} --lang ${lang}`);
  }
  const fill = (id, value) => {
    const field = $('#proxy-' + id);
    field.value = value;
    field.dispatchEvent(new window.Event('input', { bubbles: true }));
  };
  fill('server', 'my-tools.2');
  fill('tool', 'check_record');
  click('[data-client="claudecode"]');
  click('[data-proxy-mode="observe"]');
  assert.equal(await copy('tools'), 'action-firewall mcp discover claude-code --probe my-tools.2');
  const args = 'claude-code --server my-tools.2 --tool check_record=observe';
  assert.equal(await copy('proxy-plan'), 'action-firewall mcp plan ' + args);
  assert.equal(await copy('probe'), `action-firewall mcp plan ${args} --probe`);
  assert.equal(await copy('attach'), `action-firewall mcp connect ${args} --apply\naction-firewall mcp status`);
  assert.equal(await copy('detach'), 'action-firewall mcp detach claude-code --server my-tools.2 --apply');
  assert(!window.location.href.includes('my-tools.2'));
  for (const field of ['server', 'tool']) {
    for (const invalid of ['', 'a b', '--help', 'x; y', 'a=b', 'a'.repeat(129), field === 'server' ? 'action_firewall' : 'get_action_status']) {
      fill(field, invalid);
      assert(!$('#proxy-name-error').hidden);
      for (const id of ['plan', 'probe', 'attach', ...(field === 'server' ? ['tools', 'detach'] : [])]) {
        const code = $('#proxy-' + id);
        assert(code.closest('.skill-line').querySelector('button').disabled);
        assert.equal(code.textContent, '—');
      }
    }
    fill(field, 'valid');
    assert($('#proxy-name-error').hidden && !$('[data-copy-group="attach"]').disabled);
  }
  selectHash('local-setup');
  assert.match(await copy('client'), /--demo --apply$/);
  selectHash('team-setup');
  assert.match(await copy('client'), /--url https:\/\/af\.example\.com\/mcp --apply$/);
  selectHash('proxy-setup');
  assert($('#gateway-setup').hidden);
}

for (const [lang, locale] of Object.entries(locales)) {
  for (const topic of topics) {
    const path = route(lang, topic);
    const url = primary + path;
    assert(urls.has(url), url);
    const errors = [];
    const virtualConsole = new VirtualConsole().on('jsdomError', error => errors.push(error.message));
    const dom = new JSDOM(read(path + 'index.html'), {url: mirror + path, runScripts: 'outside-only', virtualConsole});
    // JSDOM has no motion preference or layout engine. Exercise the reduced-motion path.
    dom.window.matchMedia = media => ({ media, matches: media.includes('prefers-reduced-motion: reduce') });
    const doc = dom.window.document;
    pages.set(path, doc);
    assert.equal(doc.documentElement.lang, locale);
    assert.equal(doc.querySelector('#lang-select').value, lang);
    assert.equal(doc.querySelector('link[rel=canonical]').href, url);
    assert.equal(doc.querySelector('meta[property="og:url"]').content, url);
    assert.equal(doc.querySelector('meta[property="og:title"]').content, doc.title);
    assert.equal(doc.querySelectorAll('link[rel=alternate]').length, 5);
    for (const [code, name] of Object.entries({ ...locales, enFallback: 'x-default' })) {
      const expected = route(code === 'enFallback' ? 'en' : code, topic);
      assert.equal(doc.querySelector(`link[hreflang="${name}"]`).href, primary + expected);
      if (name !== 'x-default') assert.equal(doc.querySelector(`a[data-language="${code}"]`).href, mirror + expected);
    }
    const schema = JSON.parse(doc.querySelector('script[type="application/ld+json"]').textContent);
    assert.equal(schema['@type'], topic ? 'TechArticle' : 'SoftwareApplication');
    assert.equal(schema.inLanguage, locale);
    assert.equal(schema.url, url);
    assert.equal(schema.description, doc.querySelector('meta[name=description]').content);
    assert.equal(doc.querySelectorAll('h1').length, 1);
    assert(!doc.documentElement.outerHTML.includes('#playground'), path + ': stale playground anchor');
    assert(!doc.getElementById('playground'), path + ': stale playground id');
    const isHome = path === '' || ['zh/', 'ja/', 'ko/'].includes(path);
    if (topic === 'local/') {
      assert(doc.querySelector('#reminder code').textContent.includes('hooks status'));
      assert(!doc.querySelector('main').textContent.includes('DIGEST'));
      assert(doc.querySelector('main').textContent.includes('To apply, re-run with:'));
      for (const hook of ['codex', 'claude-code', 'invalid']) {
        const guide = new JSDOM(read(path + 'index.html'), {
          url: mirror + path + '?hook=' + hook + '#reminder', runScripts: 'outside-only',
        });
        guide.window.eval(read('language.js'));
        const page = guide.window.document;
        const client = hook === 'codex' ? hook : 'claude-code';
        assert.equal(page.querySelector('main code').textContent, `action-firewall hooks plan --client ${client} --project . --tools file`);
        assert.equal(page.querySelector('#reminder code').textContent, `action-firewall hooks status --client ${client} --project .`);
        const back = page.querySelector('.guide-actions .btn');
        assert.equal(back.href, mirror + route(lang, '') + (hook === 'codex' ? '?hook=codex' : '') + '#local');
        guide.window.close();
      }
    }
    if (isHome) {
      const analytics = doc.querySelector('script[src*="analytics.js"]');
      assert(analytics, 'home: analytics.js is not loaded');
      assert.equal(analytics.dataset.measurement, 'G-BS96PB0T8V');
      assert(!doc.querySelector('script[src*="googletagmanager"]'));
    } else {
      assert(!doc.querySelector('[src*="analytics.js"], [src*="googletagmanager"]'));
    }
    assert.equal(doc.querySelectorAll('a[href]').length > 10, true);
    const heading = doc.querySelector('h1').textContent;
    assert.match(heading, {en:/[a-z]/,zh:/\p{Script=Han}/u,ja:/[ぁ-んァ-ン]/,ko:/[가-힣]/}[lang]);
    // Re-initialize an already rendered document just as the browser does.
    if (!topic) {
      assert.equal(doc.querySelectorAll('main > .section').length, 8);
      assert.equal(doc.querySelectorAll('main .eyebrow').length, 8);
      const startLabel = doc.querySelector('.start-tabs').getAttribute('aria-labelledby');
      const startTitle = doc.getElementById(startLabel).textContent.trim();
      assert(startTitle && startLabel === 'start-title');
      assert.doesNotMatch(doc.querySelector('#skill').textContent, /calendar|日历|日程|Saturday|weekend|週末|주말|캘린더|달력/i);
      assert(doc.querySelector('#skill-command').textContent.endsWith('--lang ' + lang));
      assert(doc.querySelector('#int-ci').textContent.includes('python3 -I examples/ci-gate/gate.py offline'));
      assert(doc.querySelector('#int-ci').textContent.includes('python3 -I examples/ci-gate/gate.py online'));
      assert(!doc.querySelector('#int-ci').textContent.includes('action-firewall eval'));
      assert(doc.querySelector('#deployment code').textContent.includes('migrate -migrations ./migrations'));
      for (const file of ['i18n.js', 'previews.js', 'site.js']) dom.window.eval(read(file));
      assert.equal(doc.querySelector('h1').textContent, heading);
      assert.equal(startTitle, dom.window.AF_I18N[lang].start.chooseTitle);
      assert(doc.querySelector('[data-console-link]').href.startsWith(mirror + 'demo/#/'));
      assert(new URL(doc.querySelector('#receipt-seal').getAttribute('href'), doc.URL).href.startsWith(mirror + 'scenes.svg#'));
      await checkHome(dom.window, lang);
    }
    dom.window.eval(read('language.js'));
    doc.querySelector('.nav-demo').addEventListener('click', e => e.preventDefault());
    doc.querySelector('.nav-demo').click();
    assert.equal(dom.window.localStorage.getItem('action_firewall_lang'), lang);
    assert.deepEqual(errors, [], path + ': unexpected browser errors');
  }
}

for (const [path, doc] of pages) {
  for (const el of doc.querySelectorAll('[href], [src]')) {
    const value = el.getAttribute('href') ?? el.getAttribute('src');
    if (/^(https?:|data:)/.test(value)) continue;
    const target = new URL(value, doc.URL);
    assert(target.href.startsWith(mirror), path + ': ' + value);
    const file = target.pathname.slice(new URL(mirror).pathname.length);
    if (pages.has(file)) {
      if (target.hash) assert(pages.get(file).getElementById(target.hash.slice(1)), path + ': ' + value);
    } else {
      assert(existsSync(join(out, file.endsWith('/') ? file + 'index.html' : file)), path + ': ' + file);
    }
  }
}
for (const doc of pages.values()) doc.defaultView.close();

// No network: JSDOM does not load resources. Inspect the queued calls only.
for (const host of [mirror, primary, primary + 'demo/']) {
  const errors = [];
  const virtualConsole = new VirtualConsole().on('jsdomError', error => errors.push(error.message));
  const {window} = new JSDOM(read('zh/index.html'), {url: host + 'zh/?private=test#install', runScripts: 'outside-only', virtualConsole});
  const doc = window.document;
  Object.defineProperty(doc, 'currentScript', {value: {dataset: {measurement: 'G-TEST123456'}}});
  window.eval(read('analytics.js'));
  const tag = () => doc.querySelector('script[src*="googletagmanager.com"]');
  assert(!tag());
  if (host === primary) {
    const [deny, allow] = doc.querySelectorAll('.stats-choice button');
    deny.click();
    assert(!tag() && !window.dataLayer);
    doc.querySelector('.footer-row button').click();
    allow.click();
    assert(tag());
    assert.equal(window.dataLayer[2][2].page_location, primary + 'zh/');
    window.addEventListener('click', e => e.preventDefault());
    doc.querySelector('.nav-demo').click();
    doc.querySelector('a[href$="releases/latest"]').click();
    doc.dispatchEvent(new window.Event('af:install-copy'));
    assert.equal(window.dataLayer.slice(3).map(args => args[1]).join(','), 'demo_open,download_click,install_copy');
    assert(!JSON.stringify(window.dataLayer).includes('private=test'));
    assert.equal(errors.length, 0);
    doc.querySelector('.footer-row button').click();
    deny.click();
    assert(window['ga-disable-G-TEST123456']);
    assert.equal(JSON.parse(window.localStorage.getItem('af_site_analytics_v1')).allow, false);
    assert.match(errors.join(''), /Not implemented: navigation/); // opt-out reload
  } else assert(!doc.querySelector('.stats-choice'));
  window.close();
}
console.log(`PASS: ${urls.size} sitemap URLs, static translations, hreflang, structured data, mirror links and consent gates.`);
