'use strict';

const $ = selector => document.querySelector(selector);
const menu = $('#menu');
const toggle = $('#menu-toggle');

function setMenu(open) {
  menu.classList.toggle('open', open);
  toggle.setAttribute('aria-expanded', String(open));
}
toggle.addEventListener('click', () => setMenu(!menu.classList.contains('open')));
document.addEventListener('click', event => {
  if (!toggle.contains(event.target)) setMenu(false);
});
document.addEventListener('keydown', event => {
  if (event.key === 'Escape' && menu.classList.contains('open')) {
    setMenu(false);
    toggle.focus();
  }
});

const sections = [...document.querySelectorAll('main section')];
const links = [...menu.querySelectorAll('a')];
function highlightSection() {
  const current = sections.filter(section => section.getBoundingClientRect().top <= 140).pop();
  const atEnd = window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2;
  for (const link of links) {
    if (link.hash === '#' + (atEnd ? 'quickstart' : current?.id)) link.setAttribute('aria-current', 'location');
    else link.removeAttribute('aria-current');
  }
}
document.addEventListener('scroll', highlightSection, {passive: true});
highlightSection();

// v0.2.1 eval snapshots. With the other facts fixed and the amount in [1, 900],
// only the finance threshold, ownership and frequency can change the result.
const results = [
  ["allow", "SELF_SERVICE_REFUND", ["refund-small-amount"]],
  ["approve", "AMOUNT_REQUIRES_APPROVAL", ["refund-amount-approval"]],
  ["deny", "OWNER_MISMATCH", ["refund-owner-check", "refund-small-amount"]],
  ["deny", "OWNER_MISMATCH", ["refund-owner-check", "refund-amount-approval"]],
  ["quarantine", "FREQUENCY_LIMIT", ["refund-frequency-limit"]],
  ["quarantine", "FREQUENCY_LIMIT", ["refund-frequency-limit", "refund-amount-approval"]],
  ["deny", "OWNER_MISMATCH", ["refund-owner-check", "refund-frequency-limit"]],
  ["deny", "OWNER_MISMATCH", ["refund-owner-check", "refund-frequency-limit", "refund-amount-approval"]],
];
const summaries = {
  allow: 'The caller owns the order and the amount is within the self-service limit.',
  deny: 'The caller does not own this order. A hard denial overrides every other match.',
  approve: 'The amount exceeds ¥500. The request waits for finance approval and a fresh policy check.',
  quarantine: 'Five prior requests in ten minutes trigger a hold. A reviewer must investigate before the request can proceed.'
};
const amount = $('#amount');
const owner = $('#owner');
const frequent = $('#frequent');

function evaluate() {
  const mask = (amount.valueAsNumber > 500 ? 1 : 0) + (owner.checked ? 0 : 2) + (frequent.checked ? 4 : 0);
  const [decision, reason, rules] = results[mask];
  amount.style.setProperty('--progress', (amount.valueAsNumber - 1) / 899 * 100 + '%');
  $('#value').value = '¥' + amount.value;
  amount.setAttribute('aria-valuetext', amount.value + ' CNY');
  if ($('.result').dataset.mask === String(mask)) return;
  $('.result').dataset.mask = mask;
  $('.result').dataset.decision = decision;
  $('#verdict-icon').setAttribute('href', '#' + decision);
  $('#verdict').textContent = decision[0].toUpperCase() + decision.slice(1);
  $('#explain').textContent = summaries[decision];
  $('#reason').textContent = reason;
  $('#rules').textContent = rules.join('\n');
}

function example(decision) {
  amount.value = decision === 'approve' ? 600 : 499;
  owner.checked = decision !== 'deny';
  frequent.checked = decision === 'quarantine';
  evaluate();
}

for (const el of [amount, owner, frequent]) el.addEventListener('input', evaluate);
for (const link of document.querySelectorAll('.signal')) {
  link.addEventListener('click', () => example(link.dataset.decision));
}
$('#reset').addEventListener('click', () => example('allow'));
evaluate();

const modes = document.querySelectorAll('[data-command]');
const copy = $('#copy');
let feedbackTimer;
function clearFeedback() {
  clearTimeout(feedbackTimer);
  $('#copy-status').textContent = '';
  $('#copy span').textContent = 'Copy';
  $('#copy use').setAttribute('href', '#copy-icon');
}
function selectCommand(selected) {
  clearFeedback();
  for (const mode of modes) {
    mode.setAttribute('aria-pressed', String(mode === selected));
    document.getElementById(mode.dataset.command).hidden = mode !== selected;
  }
}
for (const mode of modes) mode.addEventListener('click', () => selectCommand(mode));
selectCommand(modes[0]);
copy.addEventListener('click', async () => {
  const code = $('.command:not([hidden]) pre code');
  clearFeedback();
  try {
    await navigator.clipboard.writeText(code.textContent);
    if (code.closest('.command').hidden) return;
    $('#copy use').setAttribute('href', '#allow');
    $('#copy span').textContent = 'Copied';
    $('#copy-status').textContent = 'Commands copied';
  } catch {
    const range = document.createRange();
    range.selectNodeContents(code);
    window.getSelection().removeAllRanges();
    window.getSelection().addRange(range);
    $('#copy span').textContent = 'Selected';
    $('#copy-status').textContent = 'Commands selected. Use your device’s copy command.';
  }
  feedbackTimer = setTimeout(clearFeedback, 2300);
});
