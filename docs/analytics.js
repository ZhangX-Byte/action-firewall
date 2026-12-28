// Added by the primary host to public landing pages only, never to the console.
(() => {
  const id = document.currentScript?.dataset.measurement;
  const { locale, root } = document.documentElement.dataset;
  if (!/^G-[A-Z0-9]+$/.test(id) || !locale || location.origin !== 'https://insight-into.life' ||
      location.pathname.startsWith('/demo/')) return;
  const labels = {
    en: ['Analytics settings', 'Allow Google Analytics cookies to measure visits, traffic sources, demo and download clicks, and copies of install commands?', 'Decline', 'Allow', 'Privacy'],
    zh: ['访问统计设置', '允许使用 Google Analytics Cookie 统计访问量、来源、演示和下载入口点击次数，以及安装命令的复制次数吗？', '拒绝', '允许', '隐私政策'],
    ja: ['アクセス解析の設定', 'Google Analytics の Cookie で訪問数、流入元、デモとダウンロードのクリック数、インストールコマンドのコピー回数を計測してもよろしいですか？', '拒否', '許可', 'プライバシー'],
    ko: ['방문 통계 설정', 'Google Analytics 쿠키로 방문 수, 유입 경로, 데모 및 다운로드 클릭 수, 설치 명령 복사 횟수를 집계하도록 허용하시겠습니까?', '거부', '허용', '개인정보처리방침'],
  };
  const [settings, message, decline, allow, privacy] = labels[locale];
  const key = 'af_site_analytics_v1';
  const lifetime = 180 * 86400;
  const demo = new URL(root + 'demo/', location.href);
  let enabled = false;
  function preference() {
    try {
      const saved = JSON.parse(localStorage.getItem(key));
      if (saved?.until > Date.now()) return saved.allow;
    } catch { /* ask again if preferences are unavailable */ }
  }

  function start() {
    if (enabled) return;
    enabled = true;
    window.dataLayer = window.dataLayer || [];
    function gtag() { window.dataLayer.push(arguments); }
    gtag('consent', 'default', {
      analytics_storage: 'granted', ad_storage: 'denied',
      ad_user_data: 'denied', ad_personalization: 'denied',
    });
    gtag('js', new Date());
    gtag('config', id, {
      allow_google_signals: false, allow_ad_personalization_signals: false,
      cookie_domain: 'none', cookie_expires: lifetime, cookie_update: false,
      page_location: location.origin + location.pathname,
      page_referrer: document.referrer ? new URL(document.referrer).origin : '',
    });
    const script = document.createElement('script');
    script.async = true;
    script.src = 'https://www.googletagmanager.com/gtag/js?id=' + id;
    document.head.append(script);

    function measure(name) {
      if (enabled) gtag('event', name, { send_to: id, site_language: locale });
    }
    document.addEventListener('click', event => {
      const link = event.target.closest('a[href]');
      if (!link || event.defaultPrevented) return;
      if (link.origin === demo.origin && link.pathname === demo.pathname) measure('demo_open');
      if (link.href === 'https://github.com/ZhangX-Byte/action-firewall/releases/latest') measure('download_click');
    });
    document.addEventListener('af:install-copy', () => measure('install_copy'));
  }

  function stop() {
    if (!enabled) return;
    enabled = false;
    window['ga-disable-' + id] = true;
    for (const name of ['_ga', '_ga_' + id.slice(2)]) {
      document.cookie = name + '=; Max-Age=0; Path=/; Secure; SameSite=Lax';
    }
    location.reload();
  }

  const button = document.createElement('button');
  button.type = 'button';
  button.textContent = settings;
  document.querySelector('.footer-row').append(button);
  const panel = document.createElement('aside');
  panel.className = 'stats-choice';
  panel.setAttribute('aria-label', settings);
  panel.innerHTML = '<p></p><div><a href="https://policies.google.com/privacy" target="_blank" rel="noopener noreferrer"></a><button class="btn btn-secondary btn-sm"></button><button class="btn btn-secondary btn-sm"></button></div>';
  panel.querySelector('p').textContent = message;
  panel.querySelector('a').textContent = privacy + ' ↗';
  for (const [i, choice] of [...panel.querySelectorAll('button')].entries()) {
    choice.textContent = i ? allow : decline;
    choice.addEventListener('click', () => {
      try { localStorage.setItem(key, JSON.stringify({ allow: !!i, until: Date.now() + lifetime * 1000 })); } catch { /* page only */ }
      panel.hidden = true;
      if (i) start();
      else stop();
    });
  }
  button.addEventListener('click', () => {
    panel.hidden = false;
    panel.querySelector('button').focus();
  });
  window.addEventListener('storage', event => {
    if (event.key !== key && event.key !== null) return;
    if (preference() === true) start();
    else stop();
    panel.hidden = preference() !== undefined;
  });
  const saved = preference();
  panel.hidden = saved !== undefined;
  document.body.append(panel);
  if (saved === true) start();
})();
