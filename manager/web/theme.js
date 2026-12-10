/* Apply the saved preference before the stylesheets are painted. */
(() => {
  const system = matchMedia('(prefers-color-scheme: dark)');
  const key = 'smartdns-theme';
  let choice;
  try { choice = localStorage.getItem(key); } catch {}
  if (choice !== 'light' && choice !== 'dark') choice = null;

  function apply() {
    const theme = choice || (system.matches ? 'dark' : 'light');
    document.documentElement.dataset.theme = theme;
    const button = document.getElementById('theme');
    if (!button) return;
    button.textContent = theme === 'dark' ? '☾' : '☀';
    button.title = theme === 'dark' ? 'Включить светлую тему' : 'Включить тёмную тему';
    button.setAttribute('aria-label', button.title);
  }
  apply();
  system.addEventListener('change', () => { if (!choice) apply(); });
  document.addEventListener('DOMContentLoaded', () => {
    apply();
    document.getElementById('theme').addEventListener('click', () => {
      choice = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
      try { localStorage.setItem(key, choice); } catch {}
      apply();
    });
  });
})();
