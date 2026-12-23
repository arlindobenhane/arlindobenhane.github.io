'use strict';
(() => {
  const data = JSON.parse(document.getElementById('chart-data').textContent);
  const css = v => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
  Chart.defaults.font.family = 'Archivo, sans-serif'; Chart.defaults.color = css('--muted'); Chart.defaults.font.size = 12;
  Chart.defaults.animation = matchMedia('(prefers-reduced-motion: reduce)').matches ? false : { duration: 350 };
  document.querySelectorAll('canvas[data-chart]').forEach(c => {
    const k = c.dataset.chart, d = data[k], flat = k === 'types';
    const value = { beginAtZero: true, ticks: { precision: 0, maxTicksLimit: 5 }, grid: { color: css('--line') }, border: { display: false } };
    const cat = { grid: { display: false }, border: { color: css('--line-strong') }, ticks: flat ? { autoSkip: false } : { maxTicksLimit: 8, maxRotation: 0 } };
    new Chart(c, {
      type: 'bar',
      data: { labels: d.labels, datasets: [{ label: d.name, data: d.values, backgroundColor: css(flat ? '--c2' : '--c1'), borderRadius: 4, borderSkipped: 'start', maxBarThickness: 18, categoryPercentage: .86, barPercentage: .86 }] },
      options: { maintainAspectRatio: false, indexAxis: flat ? 'y' : 'x', interaction: { mode: 'index', axis: flat ? 'y' : 'x', intersect: false }, scales: flat ? { x: value, y: cat } : { x: cat, y: { ...value, suggestedMax: 4 } },
        plugins: { legend: { display: false }, tooltip: { backgroundColor: css('--raised'), borderColor: css('--line-strong'), borderWidth: 1, titleColor: css('--text'), bodyColor: css('--text'), displayColors: false, padding: 10 } } },
    });
  });
})();
