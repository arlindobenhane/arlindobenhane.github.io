'use strict';
(() => {
  const q = document.querySelector('#dir-filter input'), folders = [...document.querySelectorAll('#dir details')], none = document.getElementById('dir-none');
  q.addEventListener('input', () => {
    const t = q.value.toLowerCase().trim(); let total = 0;
    folders.forEach(f => {
      const whole = t && f.querySelector('summary').textContent.toLowerCase().includes(t); let n = 0;
      f.querySelectorAll('li').forEach(li => { li.hidden = !(!t || whole || li.textContent.toLowerCase().includes(t)); n += !li.hidden; });
      f.hidden = !n; f.open = !!t && n > 0; total += n;
    });
    none.hidden = total > 0;
  });
})();
