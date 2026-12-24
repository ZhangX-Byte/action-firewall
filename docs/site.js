'use strict';

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const LANG_KEY = 'action_firewall_lang';
const HTML_LANG = { en: 'en', zh: 'zh-CN', ja: 'ja', ko: 'ko' };
const I18N = window.AF_I18N || {};

function parseLang(raw) {
  if (!raw) return null;
  const v = String(raw).trim().toLowerCase();
  if (v === 'zh' || v.startsWith('zh-')) return 'zh';
  if (v === 'ja' || v.startsWith('ja-')) return 'ja';
  if (v === 'ko' || v.startsWith('ko-')) return 'ko';
  if (v === 'en' || v.startsWith('en-')) return 'en';
  return null;
}

function detectInitialLang() {
  try {
    const searchLang = parseLang(new URLSearchParams(window.location.search).get('lang'));
    if (searchLang) {
      window.localStorage.setItem(LANG_KEY, searchLang);
      return searchLang;
    }
    const hash = window.location.hash || '';
    const q = hash.indexOf('?');
    if (q !== -1) {
      const hashLang = parseLang(new URLSearchParams(hash.slice(q + 1)).get('lang'));
      if (hashLang) {
        window.localStorage.setItem(LANG_KEY, hashLang);
        return hashLang;
      }
    }
  } catch { /* ignore */ }
  try {
    const stored = parseLang(window.localStorage.getItem(LANG_KEY));
    if (stored) return stored;
  } catch { /* ignore */ }
  try {
    const candidates = navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language];
    for (const item of candidates) {
      const parsed = parseLang(item);
      if (parsed) return parsed;
    }
  } catch { /* ignore */ }
  return 'en';
}

function lookup(dict, path) {
  return path.split('.').reduce((acc, part) => (acc && acc[part] !== undefined ? acc[part] : undefined), dict);
}

let currentLang = detectInitialLang();
let activeSqlCase = 'staging_allow';
let activeFinMode = 'refund';

/* Mobile Menu & Scrollspy */
const menu = $('#menu');
const menuToggle = $('#menu-toggle');
function setMenu(open) {
  menu.classList.toggle('open', open);
  menuToggle.setAttribute('aria-expanded', String(open));
}
menuToggle.addEventListener('click', () => setMenu(!menu.classList.contains('open')));
menu.addEventListener('click', () => setMenu(false));
document.addEventListener('click', (e) => {
  if (!menuToggle.contains(e.target) && !menu.contains(e.target)) setMenu(false);
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && menu.classList.contains('open')) {
    setMenu(false);
    menuToggle.focus();
  }
});

const navLinks = $$('#menu a');
const navSections = navLinks.map(a => $(a.getAttribute('href'))).filter(Boolean);
function updateScrollSpy() {
  const active = navSections.filter(s => s.getBoundingClientRect().top <= 130).pop();
  const atEnd = window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 4;
  const targetId = atEnd ? 'quickstart' : active?.id;
  for (const link of navLinks) {
    if (link.getAttribute('href') === '#' + targetId) link.setAttribute('aria-current', 'location');
    else link.removeAttribute('aria-current');
  }
}
document.addEventListener('scroll', updateScrollSpy, { passive: true });
updateScrollSpy();

/* Playground Tab Switching */
const pgTabs = $$('[data-pg-tab]');
function selectPgTab(tabName) {
  for (const btn of pgTabs) {
    const active = btn.dataset.pgTab === tabName;
    btn.setAttribute('aria-selected', String(active));
    const panel = $('#pg-' + btn.dataset.pgTab);
    if (panel) panel.hidden = !active;
  }
  updateConsoleLink();
}
for (const btn of pgTabs) {
  btn.addEventListener('click', () => selectPgTab(btn.dataset.pgTab));
}

/* Hero Architecture Outcome Jump Links */
for (const jump of $$('[data-jump-tab]')) {
  jump.addEventListener('click', () => {
    selectPgTab(jump.dataset.jumpTab);
    if (jump.dataset.jumpSql) {
      activeSqlCase = jump.dataset.jumpSql;
      renderSql();
    }
    if (jump.dataset.jumpTab === 'ci') $('#ci-reset').click();
    if (jump.dataset.jumpTab === 'refund') {
      selectFinMode('refund');
      $('#refund-freq').checked = true;
      $('#refund-owner').checked = true;
      $('#refund-amount').value = 499;
      renderFinance();
    }
  });
}

/* Playground Tab 1: Team SQL Gate */
// Only look up outcomes computed by the Go policies during the Pages build.
const previews = window.AF_PREVIEWS;
$('#bundle-source').textContent = previews.bundle;
const sqlScenarios = {
  staging_allow: 'sql_staging_allow',
  subquery_deny: 'sql_bypass_subquery_deny',
  cte_deny: 'sql_bypass_cte_deny',
  for_update_deny: 'sql_bypass_for_update_deny',
  prod_approve: 'sql_prod_approve',
};

function verdictAt(points, value) {
  return points.findLast(point => point.from <= value);
}

function showVerdict(panel, { tone, reason, rules }) {
  $('#' + panel + '-result').dataset.tone = tone;
  $('#' + panel + '-verdict-badge').textContent = tone.toUpperCase();
  $('#' + panel + '-reason-code').textContent = reason;
  $('#' + panel + '-rules').textContent = rules.join('\n');
}

// Links recommend a fixed demo scenario. No user-entered arguments or
// credentials cross the page boundary, and opening the link runs no action.
function updateConsoleLink() {
  let scenario;
  if (!$('#pg-sql').hidden) scenario = sqlScenarios[activeSqlCase];
  else if (!$('#pg-ci').hidden) scenario = 'ci_merge_pr_412';
  else {
    const tone = $('#refund-result').dataset.tone;
    scenario = activeFinMode === 'settlement'
      ? (tone === 'deny' ? 'settlement_overdraw_deny' : 'settlement_partial_allow')
      : { allow: 'allow_refund', deny: 'prompt_injection_deny', approve: 'pending_approval', quarantine: 'frequency_quarantine' }[tone];
  }
  for (const link of $$('[data-console-link]')) link.href = './demo/#/playground?scenario=' + scenario;
}

function renderSql() {
  const c = previews.sql[activeSqlCase];
  const pg = I18N[currentLang].pg;
  for (const btn of $$('[data-sql-case]')) {
    btn.setAttribute('aria-pressed', String(btn.dataset.sqlCase === activeSqlCase));
  }
  $('#sql-target-badge').textContent = c.target;
  $('#sql-preview').textContent = c.sql;
  resetCopyLabel($('[data-copy-group="sql"]'));
  showVerdict('sql', c.result);
  $('#sql-explain').textContent = pg.sqlExplain[activeSqlCase];
  $('#sql-lexer').textContent = c.lexer;
  $('#sql-facts').textContent = c.facts;
  updateConsoleLink();

  const extra = $('#sql-extra');
  extra.textContent = '';
  if (c.result.tone === 'allow') {
    const box = document.createElement('div');
    box.className = 'preview-box';
    box.innerHTML = `<div class="preview-head"><span></span><span class="preview-meta"></span></div><p></p>`;
    box.querySelector('.preview-head span:first-child').textContent = pg.sqlExtra.notifyTitle;
    box.querySelector('.preview-meta').textContent = pg.sqlExtra.notifyChannel;
    box.querySelector('p').textContent = pg.sqlExtra.notifyBody;
    extra.appendChild(box);
  } else if (c.result.tone === 'approve') {
    const box = document.createElement('div');
    box.className = 'preview-box alert-approve';
    box.innerHTML = `<div class="preview-head"><span></span></div><p></p>`;
    box.querySelector('.preview-head span').textContent = pg.sqlExtra.prodTitle;
    box.querySelector('p').textContent = pg.sqlExtra.prodBody;
    extra.appendChild(box);
  }
}

for (const btn of $$('[data-sql-case]')) {
  btn.addEventListener('click', () => {
    activeSqlCase = btn.dataset.sqlCase;
    renderSql();
  });
}

/* Playground Tab 2: CI/CD Merge Gate */
const ciLines = $('#ci-lines');
const ciAi = $('#ci-ai');
const ciSensitive = $('#ci-sensitive');
const ciPassed = $('#ci-passed');
const ciBurst = $('#ci-burst');
const ciSelf = $('#ci-self');

function renderCi() {
  const pg = I18N[currentLang].pg;
  const lines = ciLines.valueAsNumber;
  ciLines.style.setProperty('--progress', ((lines - 10) / 590) * 100 + '%');
  $('#ci-lines-val').value = String(lines);

  const key = Number(ciAi.checked) | Number(ciSensitive.checked) << 1 |
    Number(ciPassed.checked) << 2 | Number(ciBurst.checked) << 3;
  const result = verdictAt(previews.ci[key], lines);
  const { tone, exitCode } = result;
  showVerdict('ci', result);
  $('#ci-exit-pill').textContent = `--ci-exit-code: ${exitCode}`;
  $('#ci-exit-text').textContent = pg.ciExitLabel[exitCode];
  $('#ci-explain').textContent = pg.ciExplain[tone];
  updateConsoleLink();

  const extra = $('#ci-extra');
  extra.textContent = '';
  if (tone === 'approve' && ciSelf.checked) {
    const box = document.createElement('div');
    box.className = 'preview-box alert-deny';
    box.innerHTML = `<div class="preview-head"><span></span></div><p></p>`;
    box.querySelector('.preview-head span').textContent = pg.ciSelfBlockTitle;
    box.querySelector('p').textContent = pg.ciSelfBlockBody;
    extra.appendChild(box);
  } else if (tone === 'allow') {
    const box = document.createElement('div');
    box.className = 'preview-box';
    box.innerHTML = `<div class="preview-head"><span></span></div><p></p>`;
    box.querySelector('.preview-head span').textContent = pg.ciNotifyTitle;
    box.querySelector('p').textContent = pg.ciNotifyBody;
    extra.appendChild(box);
  }
}

for (const el of [ciLines, ciAi, ciSensitive, ciPassed, ciBurst, ciSelf]) {
  el.addEventListener('input', renderCi);
}
$('#ci-reset').addEventListener('click', () => {
  ciLines.value = 420;
  ciAi.checked = true;
  ciSensitive.checked = true;
  ciPassed.checked = true;
  ciBurst.checked = false;
  ciSelf.checked = true;
  renderCi();
});

/* Playground Tab 3: Refund & Partial Settlement */
const refundAmount = $('#refund-amount');
const refundOwner = $('#refund-owner');
const refundFreq = $('#refund-freq');
const settleNew = $('#settle-new');
const lowerBalance = $('#settle-lower-balance');

function selectFinMode(mode) {
  activeFinMode = mode === 'settlement' ? 'settlement' : 'refund';
  for (const btn of $$('[data-fin-mode]')) {
    btn.setAttribute('aria-pressed', String(btn.dataset.finMode === activeFinMode));
  }
  $('#fin-refund-controls').hidden = activeFinMode !== 'refund';
  $('#fin-settlement-controls').hidden = activeFinMode !== 'settlement';
  renderFinance();
}

function renderFinance() {
  const pg = I18N[currentLang].pg;
  if (activeFinMode === 'refund') {
    const val = refundAmount.valueAsNumber;
    refundAmount.style.setProperty('--progress', ((val - 1) / 899) * 100 + '%');
    $('#refund-value').value = '¥' + val;
    const key = Number(refundOwner.checked) | Number(refundFreq.checked) << 1;
    const result = verdictAt(previews.refund[key], val);
    $('#fin-tool-tag').textContent = 'refund_order@1';
    showVerdict('refund', result);
    $('#refund-explain').textContent = pg.refundExplain[result.tone];
    updateConsoleLink();
    return;
  }

  const payee = previews.settlement[lowerBalance.checked ? 'overdraw-deny' : 'partial-allow'];
  $('#settle-limit').textContent = '¥' + payee.newMinor / 100;
  const newAmt = settleNew.valueAsNumber;
  const legacyAmt = 450 - newAmt;
  settleNew.style.setProperty('--progress', (newAmt / 450) * 100 + '%');
  $('#settle-new-val').value = '¥' + newAmt;
  $('#settle-legacy-val').textContent = `¥${legacyAmt} / ¥${payee.legacyMinor / 100} ${pg.availSuffix}`;

  const result = verdictAt(payee.results, newAmt);
  $('#fin-tool-tag').textContent = 'settle_payee_balance@1';
  showVerdict('refund', result);
  $('#refund-explain').textContent = pg.settleExplain[result.tone];
  updateConsoleLink();
}

for (const btn of $$('[data-fin-mode]')) {
  btn.addEventListener('click', () => selectFinMode(btn.dataset.finMode));
}
for (const el of [refundAmount, refundOwner, refundFreq, settleNew, lowerBalance]) {
  el.addEventListener('input', renderFinance);
}
$('#refund-reset').addEventListener('click', () => {
  refundAmount.value = 499;
  refundOwner.checked = true;
  refundFreq.checked = false;
  settleNew.value = settleNew.defaultValue;
  lowerBalance.checked = false;
  renderFinance();
});

/* SQL preview, integration examples and quickstart */
const copyTimers = new Map();
function resetCopyLabel(btn) {
  const label = $('span', btn);
  const useEl = $('use', btn);
  if (label) label.textContent = I18N[currentLang].copy.idle;
  if (useEl) useEl.setAttribute('href', '#copy-icon');
}

for (const card of $$('[data-code-group]')) {
  const groupName = card.dataset.codeGroup;
  const tabs = $$('[data-tab]', card);
  const copyBtn = $(`[data-copy-group="${groupName}"]`, card);

  for (const tab of tabs) {
    tab.addEventListener('click', () => {
      for (const t of tabs) {
        const active = t === tab;
        t.setAttribute('aria-selected', String(active));
        const panel = $('#' + t.dataset.tab, card);
        if (panel) panel.hidden = !active;
      }
      if (copyBtn) resetCopyLabel(copyBtn);
    });
  }

  if (copyBtn) {
    copyBtn.addEventListener('click', async () => {
      const code = $(':scope > pre code, .code-tab-panel:not([hidden]) pre code', card);
      if (!code) return;
      clearTimeout(copyTimers.get(copyBtn));
      const c = I18N[currentLang].copy;
      try {
        await navigator.clipboard.writeText(code.textContent);
        $('use', copyBtn).setAttribute('href', '#allow');
        $('span', copyBtn).textContent = c.done;
        $('#copy-status').textContent = c.status;
      } catch {
        const range = document.createRange();
        range.selectNodeContents(code);
        window.getSelection().removeAllRanges();
        window.getSelection().addRange(range);
        $('span', copyBtn).textContent = c.selected;
      }
      copyTimers.set(copyBtn, setTimeout(() => resetCopyLabel(copyBtn), 2200));
    });
  }
}

/* Language Switching (EN / 中文 / 日本語 / 한국어) */
const langSelect = $('#lang-select');

function applyLang(lang) {
  currentLang = I18N[lang] ? lang : 'en';
  const dict = I18N[currentLang];
  document.documentElement.lang = HTML_LANG[currentLang] || 'en';
  document.title = dict.docTitle;
  const desc = $('meta[name="description"]');
  if (desc) desc.setAttribute('content', dict.docDesc);

  for (const el of $$('[data-i18n]')) {
    const val = lookup(dict, el.dataset.i18n);
    if (typeof val === 'string') el.textContent = val;
  }
  for (const el of $$('[data-i18n-html]')) {
    const val = lookup(dict, el.dataset.i18nHtml);
    if (typeof val === 'string') el.innerHTML = val;
  }
  if (langSelect) langSelect.value = currentLang;
  for (const btn of $$('.copy-btn')) resetCopyLabel(btn);

  renderSql();
  renderCi();
  renderFinance();
}

if (langSelect) {
  langSelect.addEventListener('change', () => {
    const next = parseLang(langSelect.value) || 'en';
    try {
      window.localStorage.setItem(LANG_KEY, next);
    } catch { /* ignore */ }
    applyLang(next);
  });
}

applyLang(currentLang);
