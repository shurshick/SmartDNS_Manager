/* Apply the saved preference before the stylesheets are painted. */
(() => {
  const system = matchMedia('(prefers-color-scheme: dark)');
  const key = 'smartdns-theme';
  const simpleKey = 'smartdns-simple';
  const root = document.documentElement;
  const today = new Date();
  const day = (today.getMonth() + 1) * 100 + today.getDate();
  root.toggleAttribute('data-new-year', day >= 1220 || day <= 114);
  try { root.toggleAttribute('data-simple', localStorage.getItem(simpleKey) === '1'); } catch {}
  document.addEventListener('change', event => {
    if (event.target.id !== 'simple-view') return;
    const enabled = event.target.checked;
    root.toggleAttribute('data-simple', enabled);
    if (enabled) for (const animation of document.getAnimations?.() || []) animation.cancel();
    try { localStorage.setItem(simpleKey, enabled ? '1' : '0'); } catch {}
  });
  let choice;
  try { choice = localStorage.getItem(key); } catch {}
  if (choice !== 'light' && choice !== 'dark') choice = null;

  function apply() {
    const theme = choice || (system.matches ? 'dark' : 'light');
    document.documentElement.dataset.theme = theme;
    const button = document.getElementById('theme');
    if (!button) return;
    const mode = choice || 'system';
    for (const option of document.querySelectorAll('[data-theme-option]'))
      option.setAttribute('aria-pressed', String(mode === option.dataset.themeOption));
    button.querySelector('use').setAttribute('href', theme === 'dark' ? '#i-sun' : '#i-moon');
    button.title = theme === 'dark' ? 'Включить светлую тему' : 'Включить тёмную тему';
    button.setAttribute('aria-label', button.title);
  }
  apply();
  system.addEventListener('change', () => { if (!choice) apply(); });
  document.addEventListener('DOMContentLoaded', () => {
    apply();
    if (root.hasAttribute('data-new-year')) {
      const lights = document.createElement('div');
      lights.className = 'garland';
      lights.setAttribute('aria-hidden', 'true');
      lights.innerHTML = ('<span>' + '<i></i>'.repeat(6) + '</span>').repeat(6);
      lights.insertAdjacentHTML('beforeend', '<b></b><b></b><b></b>');
      document.querySelector('.topbar').append(lights);
    }
    function choose(mode) {
      choice = mode === 'system' ? null : mode;
      try {
        if (choice) localStorage.setItem(key, choice);
        else localStorage.removeItem(key);
      } catch {}
      apply();
    }
    for (const option of document.querySelectorAll('[data-theme-option]'))
      option.onclick = () => choose(option.dataset.themeOption);
    document.getElementById('theme').onclick = () => choose(root.dataset.theme === 'dark' ? 'light' : 'dark');
  });
})();
