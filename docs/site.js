'use strict';

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const LANG_KEY = 'action_firewall_lang';
const HTML_LANG = { en: 'en', zh: 'zh-CN', ja: 'ja', ko: 'ko' };
const I18N = window.AF_I18N || {};
const siteRoot = document.documentElement.dataset.root || './';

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

let currentLang = document.documentElement.dataset.locale || detectInitialLang();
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
  const active = navSections.find(section => {
    const { top, bottom } = section.getBoundingClientRect();
    return top <= 130 && bottom > 130;
  });
  const targetId = active?.id;
  for (const link of navLinks) {
    if (link.getAttribute('href') === '#' + targetId) link.setAttribute('aria-current', 'location');
    else link.removeAttribute('aria-current');
  }
}
document.addEventListener('scroll', updateScrollSpy, { passive: true });
window.addEventListener('resize', updateScrollSpy);
updateScrollSpy();

/* Interactive example tab switching */
const activatePreview = setupTabs($('.tab-bar'), tab => {
  for (const panel of $$('.pg-inputs')) panel.hidden = panel.id !== tab.getAttribute('aria-controls');
  setRuleDetails(false);
  renderPreview();
});

/* Architecture outcome links */
for (const jump of $$('[data-jump-tab]')) {
  jump.addEventListener('click', () => {
    activatePreview($('#tab-pg-' + jump.dataset.jumpTab));
    if (jump.dataset.jumpSql) {
      activeSqlCase = jump.dataset.jumpSql;
      $('#sql-more').open = false;
      renderSql();
      if (jump.hasAttribute('data-show-sql')) setRuleDetails(true);
    }
    if (jump.dataset.jumpTab === 'ci') setCiExample(jump.dataset.jumpCi);
    if (jump.dataset.jumpTab === 'refund') {
      const example = jump.hasAttribute('data-jump-case')
        ? refundExamples[refundFlow.getAttribute('aria-labelledby')] : null;
      refundDispute.checked = !!example && dispute.checked;
      refundFreq.checked = jump.hasAttribute('data-jump-burst');
      refundOwner.checked = example?.own ?? true;
      refundAmount.value = example?.amount ?? jump.dataset.jumpAmount ?? 499;
      selectFinMode('refund');
    }
  });
}

/* Interactive example 1: Team SQL Gate */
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

// PR #412 is AI-authored, touches a sensitive path and changes 420 lines.
// Share the exact inputs and Go-generated outcomes with the full CI example.
function mergeVerdict(lines, ai, sensitive, passed, burst) {
  const key = Number(ai) | Number(sensitive) << 1 | Number(passed) << 2 | Number(burst) << 3;
  return verdictAt(previews.ci[key], lines);
}

const activity = $('#fit');
const activitySwitch = $('#activity-remind');
const traces = {
  file: { source: 'Claude Code', client: 'claudecode', target: '.github/workflows/release.yml', enabled: true },
  mcp: { source: 'Codex', client: 'codex', target: 'ledger / ledger_write', enabled: true },
  ci: { source: 'CI', target: 'PR #412 → main', enabled: true },
};
function renderActivity() {
  const tab = $('[data-trace][aria-selected="true"]');
  const key = tab.dataset.trace;
  const { source, client, target, enabled } = traces[key];
  const text = I18N[currentLang].activity;
  const example = text[key];
  const outcome = key === 'ci' ? mergeVerdict(420, true, true, enabled, false).tone
    : !enabled ? 'history' : key === 'file' ? 'bell' : 'deny';
  const icon = $('#activity-icon');
  icon.hidden = !client;
  icon.nextElementSibling.toggleAttribute('hidden', !!client);
  if (client) icon.src = `${siteRoot}clients/${client}.svg`;
  $('#activity-source').textContent = source;
  $('#activity-symbol').setAttribute('href', '#' + outcome);
  $('#activity-outcome').textContent = text[outcome];
  $('#activity-panel').setAttribute('aria-labelledby', tab.id);
  $('#activity-option').textContent = example.option;
  $('#activity-target').textContent = target;
  activitySwitch.checked = enabled;
  $('#activity-result').textContent = example[outcome];
  const link = $('#activity-next');
  link.href = key === 'ci' ? '#examples' : '#install';
  $('span', link).textContent = example.next;
}
setupTabs($('.activity-toolbar [role="tablist"]'), () => {
  renderActivity();
  replayStory(activity);
});
activitySwitch.addEventListener('change', () => {
  traces[$('[data-trace][aria-selected="true"]').dataset.trace].enabled = activitySwitch.checked;
  renderActivity();
  replayStory(activity);
});
function followActivity(event) {
  const key = $('[data-trace][aria-selected="true"]').dataset.trace;
  if (key === 'ci' && event.currentTarget.id === 'activity-next') {
    activatePreview($('#tab-pg-ci'));
    setCiExample('pr412', traces.ci.enabled);
  } else if (key === 'mcp') {
    activateStart($('#start-mcp'));
    connectionMode = 'existing';
    proxyMode = traces.mcp.enabled ? 'deny' : 'observe';
    renderClient($('[data-client="codex"]'));
  } else if (key === 'file') {
    activateStart($('#start-local'));
    if (event.currentTarget.id === 'activity-next') renderHook($('[data-hook="claude-code"]'), true);
  }
}
$('#activity-next').addEventListener('click', followActivity);
$('.hero-actions .btn-primary').addEventListener('click', followActivity);

// Highlight the part of the preview that changed. A new Watch match does
// not replay the policy decision, even if it uses the same delivery channel.
function highlight(element) {
  if (!element.animate || matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  for (const running of element.getAnimations()) {
    if (running.id === 'preview-change') running.cancel();
  }
  element.animate([
    { backgroundColor: '#eaf1ff', color: '#1d4ed8' },
    { backgroundColor: 'transparent' },
  ], { duration: 650, easing: 'ease-out', id: 'preview-change' });
}

const details = $('#rule-details');
const detailsButton = $('#show-rules');

function setRuleDetails(open) {
  details.hidden = !open;
  detailsButton.setAttribute('aria-expanded', String(open));
}
detailsButton.addEventListener('click', () => setRuleDetails(details.hidden));

function renderPreview() {
  if (!$('#pg-sql').hidden) renderSql();
  else if (!$('#pg-ci').hidden) renderCi();
  else renderFinance();
}

function updateSummary(element, value) {
  if (element.textContent === value) return;
  if (element.textContent) highlight(element);
  element.textContent = value;
}

// The visible result and the expanded diagnostic fields use the same Go verdict.
function showVerdict(panel, result, explanation, withKeyword = false) {
  const { tone, reason, rules, primary, routes = [], notify = [] } = result;
  const copy = I18N[currentLang];
  const pg = copy.pg;
  const sql = panel === 'sql';
  const ci = panel === 'ci';
  const list = new Intl.ListFormat(currentLang);
  const reviewers = list.format(routes.map(id => pg.routeNames[id] || id));
  const self = ci && tone === 'approve' && ciSelf.checked;
  const decision = $('#preview-decision');
  decision.dataset.tone = tone;
  updateSummary(decision, reviewers ? pg.review.replace('{who}', reviewers) : pg.outcomes[tone]);
  updateSummary($('#preview-reason'), explanation);
  $('#self-review').hidden = !self;

  // Keep the policy notice and each Watch match distinct in the details,
  // even when they share a channel. A record-only hit sends no message.
  const hits = (withKeyword ? result.withKeyword : result.watches) || [];
  const channels = new Set([...notify, ...hits.flatMap(hit => hit.channels || [])]);
  const teams = [...channels].map(id => pg.teams[id] || '#' + id);
  const notice = teams.length ? pg.notifyTeams.replace('{teams}', list.format(teams))
    : hits.length ? pg.recordOnly : pg.noNotification;
  const alerts = hits.filter(hit => hit.channels?.length).map(hit => pg.watchNames[hit.id]);
  updateSummary($('#preview-notice'), [notice, ...alerts].join(' · '));

  $('span', detailsButton).textContent = sql ? pg.sqlDetails : pg.details;
  $('[data-code-group="sql"]').hidden = !sql;
  const fields = $('#rule-fields');
  fields.replaceChildren();
  function field(label, value) {
    if (!value) return;
    const dt = document.createElement('dt');
    const dd = document.createElement('dd');
    dt.textContent = label;
    dd.textContent = value;
    fields.append(dt, dd);
  }
  const tool = sql ? 'execute_sql' : ci ? 'merge_pull_request'
    : activeFinMode === 'settlement' ? 'settle_payee_balance' : 'refund_order';
  field(pg.tool, tool + '@1');
  field(pg.decision, tone.toUpperCase() + ' · ' + reason);
  field(pg.labelRules, primary);
  field(pg.otherRules, rules.filter(id => id !== primary).join('\n'));
  if (sql) {
    field(pg.labelLexer, previews.sql[activeSqlCase].lexer);
    field(pg.labelFacts, previews.sql[activeSqlCase].facts);
  } else if (ci) {
    field(pg.labelExit, pg.ciExitLabel[result.exitCode]);
    if (self) field(pg.ciSelfBlockTitle, pg.ciSelfBlockBody);
  } else {
    field(pg.labelPriority, 'deny > quarantine > approve > allow');
  }
  field(pg.reviewers, reviewers);
  field(pg.policyNotice, notify.map(id => '#' + id).join(' · '));
  for (const hit of hits) {
    const recipients = hit.channels?.map(id => '#' + id).join(' · ') || pg.recordOnly;
    field(pg.watchNames[hit.id], hit.id + ' → ' + recipients);
  }
  if (!hits.length && !notify.length) field(copy.notice.preview, pg.noNotification);
  updateConsoleLink(panel, tone);
}

// The console uses preset requests. Opening a link never submits the preview.
function updateConsoleLink(panel, tone) {
  const pg = I18N[currentLang].pg;
  let scenario;
  if (panel === 'sql') scenario = sqlScenarios[activeSqlCase];
  else if (panel === 'ci') {
    if (tone === 'approve') scenario = 'ci_merge_pr_412';
  } else {
    scenario = activeFinMode === 'settlement'
      ? (tone === 'deny' ? 'settlement_overdraw_deny' : 'settlement_partial_allow')
      : { allow: 'allow_refund', deny: 'prompt_injection_deny', approve: 'pending_approval', quarantine: 'frequency_quarantine' }[tone];
  }
  const link = $('[data-console-link]');
  link.href = siteRoot + 'demo/#/' + (scenario ? 'inbox?scenario=' + scenario : 'policies?tool=merge_pull_request');
  $('span', link).textContent = !scenario ? pg.openCiPolicy
    : scenario === 'ci_merge_pr_412' ? pg.ciExample : pg.footerCta;
}

function renderSql() {
  const c = previews.sql[activeSqlCase];
  for (const btn of $$('[data-sql-case]')) {
    btn.setAttribute('aria-pressed', String(btn.dataset.sqlCase === activeSqlCase));
  }
  const advanced = $('#sql-more [aria-pressed="true"]');
  $('#sql-selection').textContent = advanced?.textContent || '';
  $('#sql-target-badge').textContent = c.target;
  $('#sql-preview').textContent = c.sql;
  resetCopyLabel($('[data-copy-group="sql"]'));
  showVerdict('sql', c.result, I18N[currentLang].pg.sqlExplain[activeSqlCase]);
}

for (const btn of $$('[data-sql-case]')) {
  btn.addEventListener('click', () => {
    activeSqlCase = btn.dataset.sqlCase;
    renderSql();
  });
}

/* Interactive example 2: CI/CD Merge Gate */
const ciLines = $('#ci-lines');
const ciAi = $('#ci-ai');
const ciSensitive = $('#ci-sensitive');
const ciPassed = $('#ci-passed');
const ciBurst = $('#ci-burst');
const ciSelf = $('#ci-self');
const ciHotfix = $('#ci-hotfix');

function renderCi() {
  const pg = I18N[currentLang].pg;
  const lines = ciLines.valueAsNumber;
  ciLines.style.setProperty('--progress', ((lines - 10) / 590) * 100 + '%');
  $('#ci-lines-val').value = String(lines);

  const result = mergeVerdict(lines, ciAi.checked, ciSensitive.checked, ciPassed.checked, ciBurst.checked);
  const { tone } = result;
  ciSelf.closest('label').hidden = tone !== 'approve';
  let explanation = pg.ciExplain[tone];
  if (tone === 'approve') {
    if (result.routes.length > 1) explanation = pg.ciBoth;
    else if (result.primary === 'approve-sensitive-path') explanation = pg.ciSensitiveReview;
    else if (result.primary === 'approve-large-ai-change') explanation = pg.ciLargeReview;
  }
  showVerdict('ci', result, explanation, ciHotfix.checked);
}

for (const el of [ciLines, ciAi, ciSensitive, ciPassed, ciBurst, ciSelf, ciHotfix]) {
  el.addEventListener('input', renderCi);
}
function setCiExample(example, passed = true) {
  const hotfix = example === 'hotfix';
  ciLines.value = hotfix ? 80 : 420;
  ciAi.checked = !hotfix;
  ciSensitive.checked = example === 'pr412';
  ciPassed.checked = passed;
  ciBurst.checked = false;
  ciSelf.checked = false;
  ciHotfix.checked = hotfix;
  $('#ci-more').open = example === 'pr412';
  renderCi();
}
$('#ci-reset').addEventListener('click', () => setCiExample());

/* Interactive example 3: Refund & Partial Settlement */
const refundAmount = $('#refund-amount');
const refundOwner = $('#refund-owner');
const refundFreq = $('#refund-freq');
const refundDispute = $('#refund-dispute');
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
  $('#finance-source').textContent = activeFinMode === 'refund' ? pg.support : pg.ledger;
  $('#finance-icon').setAttribute('href', activeFinMode === 'refund' ? '#agent' : '#receipt');
  if (activeFinMode === 'refund') {
    const val = refundAmount.valueAsNumber;
    refundAmount.style.setProperty('--progress', ((val - 1) / 899) * 100 + '%');
    $('#refund-value').value = '¥' + val;
    const key = Number(refundOwner.checked) | Number(refundFreq.checked) << 1;
    const result = verdictAt(previews.refund[key], val);
    showVerdict('refund', result, pg.refundExplain[result.tone], refundDispute.checked);
    return;
  }

  const payee = previews.settlement[lowerBalance.checked ? 'overdraw-deny' : 'partial-allow'];
  $('#settle-limit').textContent = '¥' + payee.newMinor / 100;
  const newAmt = settleNew.valueAsNumber;
  const legacyAmt = 450 - newAmt;
  settleNew.style.setProperty('--progress', (newAmt / 450) * 100 + '%');
  $('#settle-new-val').value = '¥' + newAmt;
  $('#settle-legacy-val').textContent = pg.legacyAllocation
    .replace('{amount}', `¥${legacyAmt}`)
    .replace('{balance}', `¥${payee.legacyMinor / 100}`);

  const result = verdictAt(payee.results, newAmt);
  showVerdict('refund', result, pg.settleExplain[result.tone]);
}

for (const btn of $$('[data-fin-mode]')) {
  btn.addEventListener('click', () => selectFinMode(btn.dataset.finMode));
}
for (const el of [refundAmount, refundOwner, refundFreq, refundDispute, settleNew, lowerBalance]) {
  el.addEventListener('input', renderFinance);
}
$('#refund-reset').addEventListener('click', () => {
  refundAmount.value = 499;
  refundOwner.checked = true;
  refundFreq.checked = false;
  refundDispute.checked = false;
  settleNew.value = settleNew.defaultValue;
  lowerBalance.checked = false;
  renderFinance();
});

/* SQL preview, integration examples and quickstart */
const copyTimers = new Map();
const copyRequests = new WeakMap();
function resetCopyLabel(btn) {
  clearTimeout(copyTimers.get(btn));
  copyRequests.delete(btn);
  const label = $('span', btn);
  const useEl = $('use', btn);
  if (label) label.textContent = I18N[currentLang].copy.idle;
  if (useEl) useEl.setAttribute('href', '#copy-icon');
}

for (const card of $$('[data-code-group]')) {
  const groupName = card.dataset.codeGroup;
  const tabBar = $('.code-modes', card);
  const copyBtn = $(`[data-copy-group="${groupName}"]`, card);

  if (tabBar) setupTabs(tabBar, tab => {
    for (const panel of $$('.code-tab-panel', card)) panel.hidden = panel.id !== tab.getAttribute('aria-controls');
    if (copyBtn) resetCopyLabel(copyBtn);
    if (groupName === 'install') renderSkill($('[data-client][aria-pressed="true"]'));
  });

  if (copyBtn) {
    copyBtn.addEventListener('click', async () => {
      const code = $(':scope > pre code, .code-tab-panel:not([hidden]) pre code', card);
      if (!code) return;
      resetCopyLabel(copyBtn);
      const request = Symbol();
      copyRequests.set(copyBtn, request);
      const c = I18N[currentLang].copy;
      try {
        await navigator.clipboard.writeText(code.textContent);
        if (copyRequests.get(copyBtn) !== request) return;
        if (groupName === 'install') document.dispatchEvent(new Event('af:install-copy'));
        $('use', copyBtn).setAttribute('href', '#allow');
        $('span', copyBtn).textContent = c.done;
        $('#copy-status').textContent = c.status;
      } catch {
        if (copyRequests.get(copyBtn) !== request) return;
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

const activateStart = setupTabs($('.start-tabs'), (tab, fromUser) => {
  const path = tab.getAttribute('aria-controls');
  for (const panel of $$('.start-path')) panel.hidden = panel.id !== path;
  // Keep this choice when switching languages or reloading. A link to a
  // nested command (e.g. #qs-docker) must retain its more specific target.
  if (fromUser) history.replaceState(null, '', '#' + path);
});

// Reveal a deep link even if the reader switched paths or closed a disclosure.
function revealReference(hash) {
  const target = document.getElementById(hash.slice(1).split('?')[0]);
  if (!target) return;
  const path = target.closest('.start-path');
  if (path?.hidden) activateStart(document.getElementById(path.getAttribute('aria-labelledby')));
  const panel = target.closest('.code-tab-panel');
  if (panel?.hidden) document.getElementById(panel.getAttribute('aria-labelledby')).click();
  if (target.closest('#proxy-setup')?.hidden) $('[data-mode="existing"]').click();
  if (target.closest('#local-setup')) $('[data-mode="local"]').click();
  else if (target.closest('#team-setup') || target.closest('#gateway-setup')?.hidden) $('[data-mode="team"]').click();
  for (let node = target; node; node = node.parentElement) {
    if (node.tagName === 'DETAILS') node.open = true;
  }
}
document.addEventListener('click', event => {
  const link = event.target.closest('a[href^="#"]');
  if (link && !event.defaultPrevented && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey) {
    revealReference(link.hash);
  }
});
window.addEventListener('hashchange', () => revealReference(location.hash));

function choose(buttons, active) {
  for (const button of buttons) button.setAttribute('aria-pressed', String(button === active));
}

function renderHook(button, remember = false) {
  choose($$('[data-hook]'), button);
  const client = button.dataset.hook;
  const codex = client === 'codex';
  $('#local .first-result a').setAttribute('href', codex ? 'local/?hook=codex#reminder' : 'local/#reminder');
  if (remember) {
    const url = new URL(location.href);
    if (codex) url.searchParams.set('hook', 'codex');
    else url.searchParams.delete('hook');
    history.replaceState(history.state, '', url);
  }
  const options = `--client ${client} --project . --tools file`;
  $('#hook-plan').textContent = `action-firewall hooks plan ${options}`;
  $('#hook-status').textContent = `action-firewall hooks status --client ${client} --project .`;
  $('#hook-session').textContent = I18N[currentLang].start[client];
  for (const btn of $$('#local .copy-btn')) resetCopyLabel(btn);
}
for (const button of $$('[data-hook]')) button.addEventListener('click', () => renderHook(button, true));
if (new URLSearchParams(location.search).get('hook') === 'codex') {
  choose($$('[data-hook]'), $('[data-hook="codex"]'));
}

/* Public templates only. Caller credentials never pass through the website. */
const clients = {
  codex: { file: '~/.codex/config.toml', guide: 'https://developers.openai.com/codex/mcp/' },
  claudecode: { file: '.mcp.json', guide: 'https://code.claude.com/docs/en/mcp' },
  cursor: { file: '~/.cursor/mcp.json', guide: 'https://cursor.com/docs/context/mcp' },
  antigravity: { file: 'mcp_config.json', guide: 'https://antigravity.google/docs/mcp/' },
  workbuddy: { file: 'mcp.json', guide: 'https://open.workbuddy.cn/docs/connector', httpsOnly: true },
  opencode: { file: 'opencode.json', guide: 'https://opencode.ai/docs/mcp-servers/' },
};

function mcpConfig(client, url, variable) {
  if (client === 'codex') {
    return '[mcp_servers.action_firewall]\nurl = "' + url + '"\nbearer_token_env_var = "' + variable + '"';
  }
  const bearer = token => ({ Authorization: 'Bearer ' + token });
  const servers = {
    claudecode: { type: 'http', url, headers: bearer('${' + variable + '}') },
    cursor: { url, headers: bearer('${env:' + variable + '}') },
    antigravity: { serverUrl: url, headers: bearer('<' + variable + '>') },
    workbuddy: { type: 'streamableHttp', url, headers: bearer('${USER_ACCESS_TOKEN}') },
    opencode: { type: 'remote', url, oauth: false, headers: bearer('{env:' + variable + '}') },
  };
  const root = client === 'opencode' ? 'mcp' : 'mcpServers';
  return JSON.stringify({ [root]: { action_firewall: servers[client] } }, null, 2);
}

const clientButtons = $$('[data-client]');
const skillClients = $$('[data-setup]');
// Use the same directory for the quickstart and the full MCP guide. Static
// pages are hydrated a second time in the browser, so replace, never append.
const discoveryClients = clientButtons.map(button => {
  const item = button.cloneNode(true);
  item.dataset.discover = button.dataset.client;
  delete item.dataset.client;
  item.addEventListener('click', () => renderClient(button));
  return item;
});
$('#discover-clients').replaceChildren(...discoveryClients);
const skillIntents = $$('[data-intent]');
let skillIntent = 'notify';

// These are examples of local plans. Nothing here sends a request to an AI
// client, runs the installer or writes to a gateway.
function renderSkill(button) {
  const key = button.dataset.client;
  const text = I18N[currentLang].skill;
  const example = text[skillIntent];
  const tool = key === 'workbuddy' ? 'WorkBuddy Code CLI' : button.textContent.trim();
  const profile = key === 'claudecode' ? 'claude-code' : key;
  const call = key === 'codex' ? '$action-firewall' : key === 'claudecode' ? '/action-firewall' : text.invoke;
  const source = !$('#install-source').hidden;
  choose(skillClients, skillClients.find(item => item.dataset.setup === key));
  choose(skillIntents, skillIntents.find(item => item.dataset.intent === skillIntent));
  $('#skill-icon').src = $('img', button).getAttribute('src');
  $('#skill-client').textContent = tool;
  $('#skill-call').textContent = call;
  $('#skill-question').textContent = example.prompt;
  $('#skill-condition').textContent = example.condition;
  $('#skill-outcome').textContent = example.result;
  $('#skill-need').textContent = text.requirements;
  $('#skill-command').textContent = `action-firewall init --client ${profile} --lang ${currentLang}`;
  $('#skill-upgrade').textContent = `action-firewall skill update ${profile} --lang ${currentLang}`;
  $('#skill-prereq').textContent = source ? text.fromRepo : text.fromCLI;
  $('#skill-open').textContent = text.open.replace('{tool}', tool);
  $('#skill-starter').textContent = call + ' ' + text.start;
  for (const btn of $$('#skill .copy-btn')) resetCopyLabel(btn);
}

for (const choice of skillIntents) choice.addEventListener('click', () => {
  skillIntent = choice.dataset.intent;
  renderSkill($('[data-client][aria-pressed="true"]'));
  if (!matchMedia('(prefers-reduced-motion: reduce)').matches) {
    $('.skill-plan dl').animate([{ opacity: .45, transform: 'translateY(-3px)' }, { opacity: 1, transform: 'none' }], {duration: 220});
  }
});
const modes = $$('[data-mode]');
const transports = $$('[data-transport]');
let connectionMode = 'existing';
let transport = 'stdio';
let proxyMode = 'notify';
function setProxyMode(mode) {
  proxyMode = mode;
  renderClient($('[data-client][aria-pressed="true"]'));
}
for (const button of $$('[data-proxy-mode]')) {
  button.addEventListener('click', () => setProxyMode(button.dataset.proxyMode));
}
// Only interpolate conservative, single-token CLI names. User-entered names
// stay in this document; never read them from, or put them into, a URL.
const proxyServer = $('#proxy-server');
const proxyTool = $('#proxy-tool');
function renderProxyCommands(profile) {
  function valid(input, reserved) {
    const ok = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/.test(input.value) && input.value !== reserved;
    input.setAttribute('aria-invalid', String(!ok));
    return ok;
  }
  function command(id, enabled, text) {
    const code = $('#proxy-' + id);
    const button = $('.copy-btn', code.closest('.skill-line'));
    resetCopyLabel(button);
    button.disabled = !enabled;
    code.textContent = enabled ? 'action-firewall mcp ' + text : '—';
  }
  const server = valid(proxyServer, 'action_firewall');
  const tool = valid(proxyTool, 'get_action_status');
  $('#proxy-name-error').hidden = server && tool;
  const target = `${profile} --server ${proxyServer.value}`;
  const args = `${target} --tool ${proxyTool.value}=${proxyMode}`;
  command('tools', server, `discover ${profile} --probe ${proxyServer.value}`);
  command('plan', server && tool, `plan ${args}`);
  command('probe', server && tool, `plan ${args} --probe`);
  command('attach', server && tool, `connect ${args} --apply\naction-firewall mcp status`);
  command('detach', server, `detach ${target} --apply`);
}
for (const field of [proxyServer, proxyTool]) {
  field.addEventListener('input', () => {
    const key = $('[data-client][aria-pressed="true"]').dataset.client;
    renderProxyCommands(key === 'claudecode' ? 'claude-code' : key);
  });
}
function renderProxy(profile, tool) {
  choose($$('[data-proxy-mode]'), $(`[data-proxy-mode="${proxyMode}"]`));
  $('#proxy-title').textContent = I18N[currentLang].proxy.title.replace('{tool}', tool);
  $('#proxy-discover').textContent = `action-firewall mcp discover ${profile}`;
  $('#quick-discover').textContent = $('#proxy-discover').textContent;
  resetCopyLabel($('[data-copy-group="quick-discover"]'));
  renderProxyCommands(profile);
}
function renderClient(button) {
  const key = button.dataset.client;
  const client = clients[key];
  const local = connectionMode === 'local';
  const needsHttps = local && !!client.httpsOnly;
  if (needsHttps) transport = 'stdio';
  const stdio = transport === 'stdio';
  const copy = I18N[currentLang].connect;
  choose(clientButtons, button);
  choose(discoveryClients, discoveryClients.find(item => item.dataset.discover === key));
  renderSkill(button);
  choose(modes, modes.find(b => b.dataset.mode === connectionMode));
  $('#proxy-setup').hidden = connectionMode !== 'existing';
  $('#gateway-setup').hidden = connectionMode === 'existing';
  $('#route-scope').textContent = connectionMode === 'existing' ? I18N[currentLang].proxy.boundary : copy.scope;
  choose(transports, transports.find(b => b.dataset.transport === transport));
  $('[data-transport="http"]').disabled = needsHttps;
  $('#transport-hint').hidden = !needsHttps;
  $('#local-setup').hidden = !local;
  $('#team-setup').hidden = local;
  $('#start-label').textContent = local ? copy.start : copy.credentials;
  $('#http-caller').hidden = stdio;
  $('#shell-setup').hidden = stdio ? local : key === 'workbuddy' || key === 'antigravity';
  const variable = local ? 'AF_DEMO_CALLER_TOKEN' : 'AF_CALLER_TOKEN';
  $('#token-command').textContent = `read -rs ${variable} && export ${variable}`;
  const instructions = stdio ? (local ? copy.demoIdentity : copy.env) :
    key === 'workbuddy' ? copy.connector :
    key === 'antigravity' ? copy.header : copy.env;
  $('#credential-note').textContent = instructions.replace(/\b(?:AF_)?CALLER_TOKEN\b/g, variable);
  const tool = stdio && key === 'workbuddy' ? 'WorkBuddy Code CLI' : button.textContent.trim();
  $('#client-title').textContent = copy.configure.replace('{tool}', tool);
  $('#client-path').textContent = stdio ? 'CLI · stdio' : client.file;
  $('#client-help').textContent = stdio ? copy.stdio : copy[key];
  const profile = key === 'claudecode' ? 'claude-code' : key;
  renderProxy(profile, key === 'workbuddy' ? 'WorkBuddy Code CLI' : tool);
  const endpoint = local ? '--demo' : '--url https://af.example.com/mcp';
  $('#client-code').textContent = stdio
    ? `action-firewall mcp configure ${profile} ${endpoint} --apply`
    : mcpConfig(key, local ? 'http://127.0.0.1:8080/mcp' : 'https://af.example.com/mcp', variable);
  $('#client-docs').href = stdio && key === 'workbuddy' ? 'https://www.workbuddy.cn/docs/cli/mcp' : client.guide;
  $('#connection-check').textContent = local ? copy.localCheck : copy.teamCheck;
  $('#prompt-box').hidden = !local;
  const { target, sql } = previews.sql.staging_allow;
  $('#client-prompt').textContent = copy.request + '\n' + JSON.stringify({ target_id: target, arguments: { sql } });
  $('#connection-result').innerHTML = local ? copy.localResult : copy.teamResult;
  for (const btn of $$('#connect .copy-btn')) resetCopyLabel(btn);
}
for (const button of clientButtons) button.addEventListener('click', () => renderClient(button));
for (const button of transports) button.addEventListener('click', () => {
  transport = button.dataset.transport;
  renderClient($('[data-client][aria-pressed="true"]'));
});
for (const button of modes) button.addEventListener('click', () => {
  connectionMode = button.dataset.mode;
  renderClient($('[data-client][aria-pressed="true"]'));
});
$('[data-show-existing]').addEventListener('click', () => $('[data-mode="existing"]').click());

for (const link of skillClients) link.addEventListener('click', () => {
  renderClient(clientButtons.find(button => button.dataset.client === link.dataset.setup));
});

/* Each tab list has one keyboard stop, including after a jump from another section. */
function setupTabs(root, select) {
  const tabs = $$('[role="tab"]', root);
  function activate(current, fromUser = false) {
    for (const tab of tabs) {
      const active = tab === current;
      tab.setAttribute('aria-selected', String(active));
      tab.tabIndex = active ? 0 : -1;
    }
    select(current, fromUser);
  }
  tabs.forEach((tab, index) => {
    tab.addEventListener('click', () => activate(tab, true));
    tab.addEventListener('keydown', event => {
      let next;
      switch (event.key) {
        case 'ArrowLeft': next = (index + tabs.length - 1) % tabs.length; break;
        case 'ArrowRight': next = (index + 1) % tabs.length; break;
        case 'Home': next = 0; break;
        case 'End': next = tabs.length - 1; break;
        default: return;
      }
      event.preventDefault();
      activate(tabs[next], true);
      tabs[next].focus();
    });
  });
  return activate;
}

function playOnView(stage) {
  if (!('IntersectionObserver' in window)) {
    stage.classList.add('is-playing');
    return;
  }
  const observer = new IntersectionObserver(([entry]) => {
    if (entry.intersectionRatio < .35) return;
    stage.classList.add('is-playing');
    observer.disconnect();
  }, { threshold: .35 });
  observer.observe(stage);
}

function replayStory(stage) {
  stage.classList.add('is-playing');
  for (const animation of stage.getAnimations?.({ subtree: true }) || []) {
    // Leave layout transitions (e.g. separating the two processes) alone.
    if (animation.animationName) animation.currentTime = 0;
  }
}

// This comparison illustrates a single shared rule, not live workspace data.
function renderComparison(button) {
  choose($$('[data-compare]'), button);
  const rules = I18N[currentLang].rules;
  const example = rules[button.dataset.compare];
  $('#compare-title').textContent = example.title;
  $('#compare-text').textContent = example.text;
  $('#compare-history').textContent = example.history;
  $('#compare-scope').textContent = example.scope || rules.shared;
}
for (const button of $$('[data-compare]')) button.addEventListener('click', () => renderComparison(button));

playOnView($('#handoff'));
const scaleStage = $('.scale-stage');
setupTabs($('.scale-tabs'), tab => {
  for (const panel of $$('[role="tabpanel"]', scaleStage)) {
    panel.hidden = panel.id !== tab.getAttribute('aria-controls');
  }
  replayStory(scaleStage);
});
$('#scale-replay').addEventListener('click', () => replayStory(scaleStage));
playOnView(scaleStage);

// The switch changes only the sample summary. Policy inputs and the Watch
// notification channel come from separate build-time previews.
const refundWatch = previews.watches.find(item => item.key === 'refund');
const ciWatch = previews.watches.find(item => item.key === 'ci');
const refundFlow = $('#refund-flow');
const dispute = $('#mention-dispute');
const refundExamples = {
  'case-allow': { amount: 499, own: true, target: refundWatch.target },
  'case-review': { amount: 680, own: true, target: 'order_approve' },
  'case-deny': { amount: 499, own: false, target: 'order_other' },
};

function channelLabel(watch) {
  return watch.channels.map(name => '#' + name).join(', ');
}
$('#ci-preview-channel').textContent = channelLabel(ciWatch);

function renderAlert() {
  const copy = I18N[currentLang].governance;
  $('.alert-path').classList.toggle('is-quiet', !dispute.checked);
  $('#case-channel').textContent = dispute.checked ? channelLabel(refundWatch) : copy.quiet;
  $('#case-message').textContent = dispute.checked ? copy.alert : copy.quietDetail;
}

function renderRefundExample() {
  const example = refundExamples[refundFlow.getAttribute('aria-labelledby')];
  const { tone } = verdictAt(previews.refund[Number(example.own)], example.amount);
  const copy = I18N[currentLang].governance[tone];
  $('#case-amount').textContent = '¥' + example.amount;
  $('#case-order').textContent = example.target;
  $('.decision-path').dataset.tone = tone;
  $('#case-icon').setAttribute('href', '#' + tone);
  $('#case-result').textContent = copy.result;
  $('#case-reason').textContent = copy.reason;
}

setupTabs($('.governance-tabs'), tab => {
  refundFlow.setAttribute('aria-labelledby', tab.id);
  $('.alert-path').classList.remove('is-playing');
  renderRefundExample();
  replayStory(refundFlow);
});
dispute.addEventListener('change', () => {
  refundFlow.classList.add('is-playing');
  renderAlert();
  replayStory($('.alert-path'));
});
playOnView(refundFlow);

/* The illustrations stay on their last frame. Switching a branch or
   replaying never submits a request or dispatches a notification. */
const plan = $('#deployment-plan');
const journey = $('.refund-story');
for (const stage of [plan, journey, $('#fit')]) {
  const replay = $('.replay', stage);
  replay.addEventListener('click', () => replayStory(stage));
  playOnView(stage);
}

const splitProcess = $('#split-process');
function renderDeployment() {
  const copy = I18N[currentLang].cap;
  $('#plan-caption').textContent = splitProcess.checked ? copy.splitDetail : copy.singleDetail;
}
splitProcess.addEventListener('change', () => {
  renderDeployment();
  replayStory(plan);
});
setupTabs($('.deploy-tabs'), tab => {
  for (const panel of $$('[role="tabpanel"]', plan)) {
    panel.hidden = panel.id !== tab.getAttribute('aria-controls');
  }
  replayStory(plan);
});

function renderRecheck() {
  const paid = $('#already-paid').checked;
  const copy = I18N[currentLang].how;
  journey.dataset.tone = paid ? 'deny' : 'allow';
  $('#order-check').textContent = paid ? copy.changedOrder : copy.unchanged;
  $('#prior-refund').textContent = paid ? '¥680' : '¥0';
  $('#new-refund').textContent = paid ? '¥0' : '¥680';
  $('#receipt-seal').setAttribute('href', siteRoot + 'scenes.svg#' + (paid ? 'blocked' : 'approved'));
  $('#journey-icon').setAttribute('href', paid ? '#deny' : '#allow');
  $('#journey-result').textContent = paid ? copy.stopped : copy.paidOnce;
}
$('#already-paid').addEventListener('change', () => {
  renderRecheck();
  replayStory(journey);
});

// A workflow groups existing actions. Keep a single row and one set of
// console links per action, even when it also appears in the local preview.
const catalog = $('#catalog-panel');
const picker = $('.catalog-picker', catalog);
const actions = $$('article[data-tool]', catalog);
function showWorkflow() {
  const group = catalog.getAttribute('aria-labelledby');
  picker.hidden = group !== 'group-mix';
  const selected = new Set($$('input:checked', picker).map(input => input.value));
  for (const action of actions) {
    action.hidden = picker.hidden ? action.dataset.group !== group : !selected.has(action.dataset.tool);
  }
  const empty = !actions.some(action => !action.hidden);
  $('.catalog-head', catalog).hidden = empty;
  $('.catalog-empty', catalog).hidden = !empty;
}
setupTabs($('.catalog-tabs'), tab => {
  catalog.setAttribute('aria-labelledby', tab.id);
  showWorkflow();
});
picker.addEventListener('change', showWorkflow);
showWorkflow();

/* Language Switching (EN / 中文 / 日本語 / 한국어) */
const langSelect = $('#lang-select');

function applyLang(lang) {
  currentLang = I18N[lang] ? lang : 'en';
  const dict = I18N[currentLang];
  document.documentElement.lang = HTML_LANG[currentLang] || 'en';
  document.title = dict.docTitle;
  $('meta[name="description"]').content = dict.docDesc;
  $('meta[property="og:description"]').content = dict.docDesc;
  $('meta[property="og:title"]').content = dict.docTitle;

  for (const el of $$('[data-i18n]')) {
    const val = lookup(dict, el.dataset.i18n);
    if (typeof val === 'string') el.textContent = val;
  }
  for (const el of $$('[data-i18n-html]')) {
    const val = lookup(dict, el.dataset.i18nHtml);
    if (typeof val === 'string') el.innerHTML = val;
  }
  for (const el of $$('[data-i18n-label]')) el.setAttribute('aria-label', lookup(dict, el.dataset.i18nLabel));
  if (langSelect) langSelect.value = currentLang;
  for (const btn of $$('.copy-btn')) resetCopyLabel(btn);

  renderActivity();
  renderHook($('[data-hook][aria-pressed="true"]'));
  renderComparison($('[data-compare][aria-pressed="true"]'));
  renderDeployment();
  renderRecheck();
  renderRefundExample();
  renderClient($('[data-client][aria-pressed="true"]'));
  renderAlert();
  renderPreview();
  updateScrollSpy();
}

// Source-only previews lack the generated language routes.
if (!document.documentElement.dataset.locale) {
  langSelect.addEventListener('change', () => {
    const next = parseLang(langSelect.value) || 'en';
    try {
      window.localStorage.setItem(LANG_KEY, next);
    } catch { /* ignore */ }
    const url = new URL(window.location.href);
    if (url.searchParams.has('lang')) {
      url.searchParams.set('lang', next);
      history.replaceState(null, '', url);
    }
    applyLang(next);
  });
  window.addEventListener('storage', event => {
    const next = event.key === LANG_KEY && parseLang(event.newValue);
    if (next && next !== currentLang) applyLang(next);
  });
}

applyLang(currentLang);
revealReference(location.hash);
