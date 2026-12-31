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
assert.equal(urls.size, 17);
assert(urls.has(primary + 'demo/'));
assert(!read('demo/index.html').includes('analytics.js'));
const pages = new Map();

for (const [lang, locale] of Object.entries(locales)) {
  for (const topic of ['', 'skill/', 'mcp/', 'audit/']) {
    const path = route(lang, topic);
    const url = primary + path;
    assert(urls.has(url), url);
    const dom = new JSDOM(read(path + 'index.html'), {url: mirror + path, runScripts: 'outside-only'});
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
    assert(!doc.querySelector('[src*="analytics.js"], [src*="googletagmanager"]'));
    assert.equal(doc.querySelectorAll('a[href]').length > 10, true);
    const heading = doc.querySelector('h1').textContent;
    assert.match(heading, {en:/[a-z]/,zh:/\p{Script=Han}/u,ja:/[ぁ-んァ-ン]/,ko:/[가-힣]/}[lang]);
    // Re-initialize an already rendered document just as the browser does.
    if (!topic) {
      assert(doc.querySelector('#skill-command').textContent.endsWith('--lang ' + lang));
      for (const file of ['i18n.js', 'previews.js', 'site.js']) dom.window.eval(read(file));
      assert.equal(doc.querySelector('h1').textContent, heading);
      assert(doc.querySelector('[data-console-link]').href.startsWith(mirror + 'demo/#/'));
      assert(new URL(doc.querySelector('#receipt-seal').getAttribute('href'), doc.URL).href.startsWith(mirror + 'scenes.svg#'));
    }
    dom.window.eval(read('language.js'));
    doc.querySelector('.nav-demo').addEventListener('click', e => e.preventDefault());
    doc.querySelector('.nav-demo').click();
    assert.equal(dom.window.localStorage.getItem('action_firewall_lang'), lang);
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
console.log('PASS: 17 sitemap URLs, static translations, hreflang, structured data, mirror links and consent gates.');
