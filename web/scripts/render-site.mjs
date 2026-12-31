import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { JSDOM } from 'jsdom';
import { guides, labels } from './site-guides.mjs';

const out = process.argv[2];
const read = file => readFileSync(join(out, file), 'utf8');
const template = read('index.html');
const origin = 'https://insight-into.life/';
const project = 'https://github.com/ZhangX-Byte/action-firewall';
const locales = { en: 'en', zh: 'zh-CN', ja: 'ja', ko: 'ko' };
const route = (lang, topic = '') => (lang === 'en' ? '' : lang + '/') + (topic ? topic + '/' : '');
const pages = [];
const version = file => createHash('sha256').update(read(file)).digest('hex').slice(0, 16);

function meta(doc, lang, topic, title, description) {
  const url = origin + route(lang, topic);
  doc.title = title;
  doc.querySelector('meta[name="description"]').content = description;
  doc.querySelector('meta[property="og:title"]').content = title;
  doc.querySelector('meta[property="og:description"]').content = description;
  doc.querySelector('meta[property="og:url"]').content = url;
  doc.querySelector('link[rel=canonical]').href = url;
  for (const [code, locale] of Object.entries({ ...locales, default: 'x-default' })) {
    const alt = doc.createElement('link');
    alt.rel = 'alternate';
    alt.hreflang = locale;
    alt.href = origin + route(code === 'default' ? 'en' : code, topic);
    doc.head.append(alt, '\n');
  }

  const schema = topic ? {
    '@type': 'TechArticle', headline: title, about: { '@id': origin + '#software' },
  } : {
    '@type': 'SoftwareApplication', '@id': origin + '#software', name: 'Action Firewall',
    applicationCategory: 'DeveloperApplication', operatingSystem: 'Linux, macOS, Windows',
    downloadUrl: project + '/releases/latest', license: project + '/blob/main/LICENSE',
  };
  const data = doc.createElement('script');
  data.type = 'application/ld+json';
  data.textContent = JSON.stringify({
    '@context': 'https://schema.org', ...schema, url, description, inLanguage: locales[lang],
  }).replaceAll('<', '\\u003c');
  doc.head.append(data, '\n');
  pages.push(url);
}

function makeGuide(doc, topic, lang, dict, preview, home, root) {
  const guide = guides[topic];
  const text = guide[lang];
  const samples = guide.examples?.(lang, dict, preview);
  if (samples) assert.equal(samples.length, text.steps.length, `${topic} / ${lang}`);
  const main = doc.querySelector('main');
  doc.querySelectorAll('#menu, #menu-toggle, script[src], #copy-status').forEach(el => el.remove());
  for (const link of doc.querySelectorAll('header a[href^="#"], footer a[href^="#"]')) {
    link.href = home + link.hash;
  }
  main.className = 'guide';
  main.innerHTML = `<article class="wrap">
    <div class="guide-intro">
      <nav class="guide-nav"></nav>
      <h1></h1><p></p>
    </div>
    <ol></ol>
    <div class="guide-actions">
      <a class="btn btn-primary btn-lg"></a>
      <a class="source-link" href="${project}/blob/main/docs/${guide.docs}"></a>
    </div>
  </article>`;
  main.querySelector('h1').textContent = text.title;
  main.querySelector('.guide-intro p').textContent = text.intro;
  main.querySelector('.guide-actions .btn').href = (guide.next.startsWith('#') ? home : root) + guide.next;
  main.querySelector('.guide-actions .btn').textContent = text.cta;
  main.querySelector('.guide-actions .source-link').textContent = labels[lang].docs + ' ↗';
  for (const [i, [title, body]] of text.steps.entries()) {
    const li = doc.createElement('li');
    if (guide.anchors?.[i]) li.id = guide.anchors[i];
    li.innerHTML = `<span aria-hidden="true">0${i+1}</span><div><h2></h2><p></p><pre><code></code></pre></div>`;
    li.querySelector('h2').textContent = title;
    li.querySelector('p').textContent = body;
    if (samples?.[i]) li.querySelector('code').textContent = samples[i];
    else li.querySelector('pre').remove();
    main.querySelector('ol').append(li);
  }
}

function render(lang, topic = '') {
  const path = route(lang, topic);
  const root = '../'.repeat(path.split('/').length - 1) || './';
  const home = topic ? '../' : './';
  // Run the actual landing-page renderer against local, trusted build inputs.
  // No remote resources are fetched, and the browser still owns interactivity.
  const dom = new JSDOM(template, { url: origin + path, runScripts: 'outside-only' });
  const { document: doc } = dom.window;
  const html = doc.documentElement;
  html.dataset.root = root;
  html.dataset.locale = lang;
  for (const el of doc.querySelectorAll('[href^="./"], [src^="./"]')) {
    const attr = el.hasAttribute('href') ? 'href' : 'src';
    el.setAttribute(attr, root + el.getAttribute(attr).slice(2));
  }
  dom.window.IntersectionObserver = class { observe() {} };
  for (const file of ['i18n.js', 'previews.js', 'site.js']) dom.window.eval(read(file));
  const dict = dom.window.AF_I18N[lang];
  for (const attr of ['data-i18n', 'data-i18n-label', 'data-i18n-html']) {
    for (const el of doc.querySelectorAll('[' + attr + ']')) {
      const key = el.getAttribute(attr);
      assert.equal(typeof key.split('.').reduce((o, k) => o?.[k], dict), 'string', lang + ': ' + key);
    }
  }
  doc.querySelector(`#lang-select option[value="${lang}"]`).defaultSelected = true;
  if (topic) {
    makeGuide(doc, topic, lang, dict, dom.window.AF_PREVIEWS.sql.staging_allow, home, root);
    const guide = guides[topic][lang];
    const title = guide.title.includes('Action Firewall') ? guide.title : guide.title + ' | Action Firewall';
    meta(doc, lang, topic, title, guide.intro);
  } else {
    meta(doc, lang, topic, dict.docTitle, dict.docDesc);
    const nav = doc.createElement('nav');
    nav.className = 'guide-nav wrap';
    doc.querySelector('footer').prepend(nav);
  }
  const nav = doc.querySelector('.guide-nav');
  nav.setAttribute('aria-label', labels[lang].guides);
  nav.innerHTML = `<strong>${labels[lang].guides}</strong>`;
  for (const slug of Object.keys(guides)) {
    const a = doc.createElement('a');
    assert(labels[lang][slug], `${lang}: missing guide name for ${slug}`);
    a.textContent = labels[lang][slug];
    a.href = home + slug + '/';
    if (slug === topic) a.setAttribute('aria-current', 'page');
    nav.append(a);
  }
  const langs = doc.createElement('nav');
  langs.className = 'footer-links languages';
  langs.setAttribute('aria-label', dict.nav.language);
  for (const option of doc.querySelectorAll('#lang-select option')) {
    const a = doc.createElement('a');
    a.href = root + route(option.value, topic);
    a.dataset.language = option.value;
    a.lang = locales[option.value];
    a.textContent = option.textContent;
    if (option.value === lang) a.setAttribute('aria-current', 'page');
    langs.append(a);
  }
  doc.querySelector('.footer-row').append(langs);
  const script = doc.createElement('script');
  script.defer = true;
  script.src = root + 'language.js';
  doc.head.append(script, '\n');
  for (const el of doc.querySelectorAll('script[src], link[rel=stylesheet]')) {
    const attr = el.tagName === 'SCRIPT' ? 'src' : 'href';
    const path = el.getAttribute(attr);
    el.setAttribute(attr, path + '?v=' + version(path.slice(root.length)));
  }
  mkdirSync(join(out, path), { recursive: true });
  writeFileSync(join(out, path, 'index.html'), dom.serialize());
  dom.window.close();
}

for (const lang of Object.keys(locales)) {
  render(lang);
  for (const slug of Object.keys(guides)) render(lang, slug);
}
pages.push(origin + 'demo/');
writeFileSync(join(out, 'sitemap.xml'), `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${pages.map(url => '  <url><loc>' + url + '</loc></url>').join('\n')}
</urlset>
`);
console.log('Rendered', pages.length - 1, 'localized pages and sitemap.xml');
