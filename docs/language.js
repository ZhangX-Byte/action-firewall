// Generated routes work under both the primary domain and a Pages project prefix.
(() => {
  const links = [...document.querySelectorAll('a[data-language]')];
  const current = document.documentElement.dataset.locale;
  const key = 'action_firewall_lang';
  const selector = document.getElementById('lang-select');
  const url = new URL(location.href);
  const [anchor, query] = url.hash.split('?');
  const params = new URLSearchParams(query);
  const legacy = url.searchParams.get('lang') || params.get('lang');
  if (legacy) {
    url.searchParams.delete('lang');
    params.delete('lang');
    if (query) url.hash = anchor + (params.size ? '?' + params : '');
  }
  // Keep the selected file hook on the localized guide and its return link.
  // Only use the two commands shipped with the site, never text from a URL.
  const localGuide = document.querySelector('.guide #reminder');
  if (localGuide && url.searchParams.get('hook') === 'codex') {
    for (const code of document.querySelectorAll('.guide pre code')) {
      code.textContent = code.textContent.replace('--client claude-code', '--client codex');
    }
    document.querySelector('.guide-actions .btn').search = '?hook=codex';
  }
  function navigate(lang, replace = false) {
    const target = links.find(a => a.dataset.language === lang);
    if (!target) return;
    const next = new URL(target.href);
    next.hash = url.hash;
    next.search = legacy ? url.search : location.search;
    if (next.href !== location.href) {
      if (replace) location.replace(next.href);
      else location.assign(next.href);
    }
  }
  function remember(lang) {
    try { localStorage.setItem(key, lang); } catch { /* optional */ }
  }
  if (legacy) {
    const requested = legacy.toLowerCase().split('-')[0];
    const choice = links.some(a => a.dataset.language === requested) ? requested : current;
    remember(choice);
    navigate(choice, true);
  }
  // Browsing a localized link in a new tab must not redirect all other tabs.
  // Persist a deliberate choice and hand the current language to the demo.
  const demo = new URL(document.documentElement.dataset.root + 'demo/', location.href);
  document.addEventListener('click', event => {
    const link = event.target.closest('a[href]');
    if (link?.dataset.language) {
      link.search = new URLSearchParams(location.search).get('hook') === 'codex' ? '?hook=codex' : '';
      link.hash = location.hash;
      remember(link.dataset.language);
    }
    if (link?.origin === demo.origin && link.pathname === demo.pathname) remember(current);
  });
  selector.addEventListener('change', () => {
    remember(selector.value);
    url.hash = location.hash;
    navigate(selector.value);
  });
  window.addEventListener('pageshow', () => { selector.value = current; });
  window.addEventListener('storage', event => {
    if (event.key === key && event.newValue && event.newValue !== current) {
      url.hash = location.hash;
      navigate(event.newValue, true);
    }
  });
})();
