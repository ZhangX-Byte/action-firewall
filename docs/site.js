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
const SQL_CASES = {
  staging_allow: {
    target: 'staging_orders_db',
    sql: "UPDATE orders\nSET status = 'archived'\nWHERE tenant_id = 'acme' AND updated_at < '2026-01-01';",
    tone: 'allow',
    verdict: 'ALLOW',
    reason: 'STAGING_SCOPED_WRITE',
    lexer: 'sql_op="UPDATE", sql_has_where=true, sql_multi_stmt=false',
    facts: 'environment="staging", row_estimate_available=true, estimated_rows=12',
    rules: 'sql-staging-small-write (notify: team-db-alerts)',
    extra: 'notify',
  },
  subquery_deny: {
    target: 'staging_orders_db',
    sql: "UPDATE orders\nSET status = (SELECT status FROM flags WHERE id = 1);",
    tone: 'deny',
    verdict: 'DENY',
    reason: 'SQL_MISSING_WHERE',
    lexer: 'sql_op="UPDATE", sql_has_where=false, sql_multi_stmt=false',
    facts: 'environment="staging", row_estimate_available=true, estimated_rows=12',
    rules: 'sql-deny-unscoped-write',
    extra: null,
  },
  cte_deny: {
    target: 'staging_orders_db',
    sql: "WITH d AS (DELETE FROM audit_logs RETURNING *)\nSELECT count(*) FROM d;",
    tone: 'deny',
    verdict: 'DENY',
    reason: 'SQL_UNKNOWN_OP',
    lexer: 'sql_op="UNKNOWN" (WITH CTE fail-closed), sql_multi_stmt=false',
    facts: 'environment="staging"',
    rules: 'sql-deny-unknown-or-multi',
    extra: null,
  },
  for_update_deny: {
    target: 'prod_orders_db',
    sql: "SELECT id, balance FROM accounts\nWHERE id = 42 FOR UPDATE;",
    tone: 'deny',
    verdict: 'DENY',
    reason: 'SQL_UNKNOWN_OP',
    lexer: 'sql_op="UNKNOWN" (FOR UPDATE lock), sql_multi_stmt=false',
    facts: 'environment="prod"',
    rules: 'sql-deny-unknown-or-multi',
    extra: null,
  },
  prod_approve: {
    target: 'prod_orders_db',
    sql: "UPDATE orders\nSET priority = 'vip'\nWHERE order_id = 'ord_8821';",
    tone: 'approve',
    verdict: 'APPROVE',
    reason: 'PROD_DB_APPROVAL',
    lexer: 'sql_op="UPDATE", sql_has_where=true, sql_multi_stmt=false',
    facts: 'environment="prod", row_estimate_available=true, estimated_rows=1',
    rules: 'sql-prod-write-approval (route: tech_lead, disallow_self_approval: true)',
    extra: 'prod',
  },
};

function renderSql() {
  const c = SQL_CASES[activeSqlCase] || SQL_CASES.staging_allow;
  const pg = I18N[currentLang].pg;
  for (const btn of $$('[data-sql-case]')) {
    btn.setAttribute('aria-pressed', String(btn.dataset.sqlCase === activeSqlCase));
  }
  $('#sql-target-badge').textContent = c.target;
  $('#sql-preview').textContent = c.sql;
  resetCopyLabel($('[data-copy-group="sql"]'));
  $('#sql-result').dataset.tone = c.tone;
  $('#sql-verdict-badge').textContent = c.verdict;
  $('#sql-reason-code').textContent = c.reason;
  $('#sql-explain').textContent = pg.sqlExplain[activeSqlCase];
  $('#sql-lexer').textContent = c.lexer;
  $('#sql-facts').textContent = c.facts;
  $('#sql-rules').textContent = c.rules;

  const extra = $('#sql-extra');
  extra.textContent = '';
  if (c.extra === 'notify') {
    const box = document.createElement('div');
    box.className = 'preview-box';
    box.innerHTML = `<div class="preview-head"><span></span><span class="preview-meta"></span></div><p></p>`;
    box.querySelector('.preview-head span:first-child').textContent = pg.sqlExtra.notifyTitle;
    box.querySelector('.preview-meta').textContent = pg.sqlExtra.notifyChannel;
    box.querySelector('p').textContent = pg.sqlExtra.notifyBody;
    extra.appendChild(box);
  } else if (c.extra === 'prod') {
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

  const matched = [];
  if (!ciPassed.checked) matched.push('ci-deny-failed-checks');
  if (ciBurst.checked) matched.push('ci-quarantine-merge-burst');
  if (ciSensitive.checked) matched.push('ci-approve-sensitive-path');
  if (ciAi.checked && lines > 300) matched.push('ci-approve-large-ai-diff');
  if (matched.length === 0) matched.push('ci-allow-small-green-pr');

  let tone = 'allow';
  let verdict = 'ALLOW';
  let reason = 'SMALL_GREEN_PR_ALLOW';
  let exitCode = 0;

  if (!ciPassed.checked) {
    tone = 'deny';
    verdict = 'DENY';
    reason = 'CHECKS_FAILED';
    exitCode = 12;
  } else if (ciBurst.checked) {
    tone = 'quarantine';
    verdict = 'QUARANTINE';
    reason = 'MERGE_VELOCITY_LIMIT';
    exitCode = 11;
  } else if (ciSensitive.checked || (ciAi.checked && lines > 300)) {
    tone = 'approve';
    verdict = 'APPROVE';
    reason = ciSensitive.checked ? 'SENSITIVE_PATH_APPROVAL' : 'LARGE_AI_DIFF_APPROVAL';
    exitCode = 10;
  }

  $('#ci-result').dataset.tone = tone;
  $('#ci-verdict-badge').textContent = verdict;
  $('#ci-reason-code').textContent = reason;
  $('#ci-exit-pill').textContent = `--ci-exit-code: ${exitCode}`;
  $('#ci-exit-text').textContent = pg.ciExitLabel[exitCode];
  $('#ci-explain').textContent = pg.ciExplain[tone];
  $('#ci-rules').textContent = matched.join('\n');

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

const REFUND_TABLE = [
  ['allow', 'SELF_SERVICE_REFUND', ['refund-small-amount']],
  ['approve', 'AMOUNT_REQUIRES_APPROVAL', ['refund-amount-approval']],
  ['deny', 'OWNER_MISMATCH', ['refund-owner-check', 'refund-small-amount']],
  ['deny', 'OWNER_MISMATCH', ['refund-owner-check', 'refund-amount-approval']],
  ['quarantine', 'FREQUENCY_LIMIT', ['refund-frequency-limit']],
  ['quarantine', 'FREQUENCY_LIMIT', ['refund-frequency-limit', 'refund-amount-approval']],
  ['deny', 'OWNER_MISMATCH', ['refund-owner-check', 'refund-frequency-limit']],
  ['deny', 'OWNER_MISMATCH', ['refund-owner-check', 'refund-frequency-limit', 'refund-amount-approval']],
];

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
    const mask = (val > 500 ? 1 : 0) + (refundOwner.checked ? 0 : 2) + (refundFreq.checked ? 4 : 0);
    const [tone, reason, rules] = REFUND_TABLE[mask];
    $('#fin-tool-tag').textContent = 'refund_order@1';
    $('#refund-result').dataset.tone = tone;
    $('#refund-verdict-badge').textContent = tone.toUpperCase();
    $('#refund-reason-code').textContent = reason;
    $('#refund-explain').textContent = pg.refundExplain[tone];
    $('#refund-rules').textContent = rules.join('\n');
    return;
  }

  const newAmt = settleNew.valueAsNumber;
  const legacyAmt = 450 - newAmt;
  settleNew.style.setProperty('--progress', (newAmt / 450) * 100 + '%');
  $('#settle-new-val').value = '¥' + newAmt;
  $('#settle-legacy-val').textContent = `¥${legacyAmt} / ¥600 ${pg.availSuffix}`;

  const overdraw = newAmt > 400;
  const tone = overdraw ? 'deny' : 'allow';
  $('#fin-tool-tag').textContent = 'settle_payee_balance@1';
  $('#refund-result').dataset.tone = tone;
  $('#refund-verdict-badge').textContent = overdraw ? 'DENY' : 'ALLOW';
  $('#refund-reason-code').textContent = overdraw ? 'NEW_CLEAR_EXCEEDS_AVAILABLE' : 'PARTIAL_SETTLEMENT_VERIFIED';
  $('#refund-explain').textContent = pg.settleExplain[tone];
  $('#refund-rules').textContent = overdraw
    ? 'settlement-new-balance-guard'
    : 'settlement-partial-receipt-match';
}

for (const btn of $$('[data-fin-mode]')) {
  btn.addEventListener('click', () => selectFinMode(btn.dataset.finMode));
}
for (const el of [refundAmount, refundOwner, refundFreq, settleNew]) {
  el.addEventListener('input', renderFinance);
}
$('#refund-reset').addEventListener('click', () => {
  refundAmount.value = 499;
  refundOwner.checked = true;
  refundFreq.checked = false;
  settleNew.value = 250;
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
