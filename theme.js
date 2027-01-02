(() => {
  try {
    const t = localStorage.getItem('surgTheme');
    if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t;
  } catch (_) {}
})();
