(() => {
  const search = document.querySelector('#search');
  const clearSearch = document.querySelector('#clear-search');
  const riskButtons = [...document.querySelectorAll('[data-risk-filter]')];
  const checks = [...document.querySelectorAll('.check')];
  const categories = [...document.querySelectorAll('.category')];
  const count = document.querySelector('#result-count');
  const empty = document.querySelector('#empty-state');
  const select = document.querySelector('#category-select');
  let risk = 'ALL';

  function applyFilters() {
    const query = search.value.trim().toLowerCase();
    let visible = 0;
    checks.forEach(check => {
      const show = (risk === 'ALL' || check.dataset.risk === risk) && (!query || check.dataset.search.includes(query));
      check.hidden = !show;
      if (show) visible += 1;
    });
    categories.forEach(category => {
      category.hidden = ![...category.querySelectorAll('.check')].some(check => !check.hidden);
    });
    count.value = `${visible} check${visible === 1 ? '' : 's'}`;
    count.textContent = count.value;
    empty.hidden = visible !== 0;
    clearSearch.hidden = !query;
    document.querySelectorAll('[data-category-link]').forEach(link => {
      const target = document.getElementById(link.getAttribute('href').slice(1));
      link.classList.toggle('active', target && !target.hidden);
    });
  }

  search.addEventListener('input', applyFilters);
  clearSearch.addEventListener('click', () => { search.value = ''; search.focus(); applyFilters(); });
  riskButtons.forEach(button => button.addEventListener('click', () => {
    risk = button.dataset.riskFilter;
    riskButtons.forEach(item => {
      const active = item === button;
      item.classList.toggle('active', active);
      item.setAttribute('aria-pressed', String(active));
    });
    applyFilters();
  }));
  document.querySelector('#expand-visible').addEventListener('click', () => {
    checks.forEach(check => { if (!check.hidden) check.open = true; });
  });
  document.querySelector('#collapse-all').addEventListener('click', () => {
    checks.forEach(check => { check.open = false; });
  });
  document.querySelector('#reset-filters').addEventListener('click', () => {
    search.value = '';
    riskButtons[0].click();
    search.focus();
  });
  select.addEventListener('change', () => {
    if (!select.value) return;
    const target = document.getElementById(select.value.toLowerCase());
    if (target) target.scrollIntoView({ behavior: 'smooth', block: 'start' });
    select.value = '';
  });
  if (window.location.hash.startsWith('#check-')) {
    const target = document.querySelector(window.location.hash);
    if (target) target.open = true;
  }
})();
