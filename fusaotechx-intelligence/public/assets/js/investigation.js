'use strict';
(() => {
  // Separadores, com o ativo guardado no endereço
  const tabs = [...document.querySelectorAll('[role=tab]')];
  const run = document.getElementById('run');
  const select = (t, push = true) => {
    tabs.forEach(b => { const on = b === t; b.setAttribute('aria-selected', on); b.tabIndex = on ? 0 : -1; document.getElementById(b.getAttribute('aria-controls')).hidden = !on; });
    const bar = t.parentElement; bar.scrollLeft = t.offsetLeft - bar.offsetLeft - 20;
    if (push) history.replaceState(null, '', '#' + t.getAttribute('aria-controls'));
  };
  tabs.forEach((t, i) => {
    t.addEventListener('click', () => select(t));
    t.addEventListener('keydown', e => { const d = { ArrowRight: 1, ArrowLeft: -1 }[e.key]; if (d) { const n = tabs[(i + d + tabs.length) % tabs.length]; select(n); n.focus(); } });
  });
  const pick = () => tabs.find(t => '#' + t.getAttribute('aria-controls') === location.hash);
  select(pick() || tabs[run ? 2 : 0], false);
  addEventListener('hashchange', () => { const t = pick(); if (t) select(t, false); });

  // Execução: cada pedido corre uma tarefa. Em paralelo com o cron, sem conflito.
  const icons = { pending: 'bi-circle', processing: 'bi-arrow-repeat', completed: 'bi-check-lg', failed: 'bi-x-lg' };
  if (run) {
    const $ = id => document.getElementById(id); let errors = 0, done = false;
    const paint = s => {
      $('pct').textContent = s.progress; $('nf').textContent = s.findings;
      const bar = run.querySelector('.prog'); bar.setAttribute('aria-valuenow', s.progress); bar.firstElementChild.style.width = s.progress + '%';
      const st = $('status'); st.textContent = s.label; st.className = 'tag ' + s.status;
      const cur = s.tasks.filter(t => t.status === 'processing'), last = s.tasks.filter(t => ['completed', 'failed'].includes(t.status)), wait = s.tasks.filter(t => t.status === 'pending');
      $('now').textContent = cur.length ? 'A consultar ' + [...new Set(cur.map(t => t.source))].slice(0, 3).join(', ') : wait.length ? `${last.length} de ${s.tasks.length} consultas feitas. A seguir: ${wait[0].source}` : 'A correlacionar e a preparar o relatório…';
      for (const t of s.tasks) {
        const r = document.querySelector(`[data-task="${t.id}"]`); if (!r) continue;
        r.dataset.s = t.status; r.querySelector('i').className = 'bi ' + icons[t.status]; r.querySelector('.out').textContent = t.outcome || (t.status === 'processing' ? 'A consultar' : 'Em espera');
        let m = r.querySelector('.msg'); if (t.message && !m) { m = document.createElement('span'); m.className = 'msg'; r.append(m); } if (m) m.textContent = t.message || '';
      }
    };
    const loop = async () => {
      while (!done) {
        try {
          const s = await FTX.post(`/investigations/${run.dataset.id}/tick`); if (done) return; errors = 0; paint(s);
          if (!['pending', 'processing'].includes(s.status)) { done = true; location.hash = 'analise'; location.reload(); return; }
          if (!s.ran) await new Promise(r => setTimeout(r, 3000));
        } catch (x) {
          if (++errors > 6) { done = true; $('now').textContent = x.message + ' As consultas continuam pelo cron; recarregue a página mais tarde.'; return; }
          await new Promise(r => setTimeout(r, 2500 * errors));
        }
      }
    };
    loop(); setTimeout(loop, 600); setTimeout(loop, 1200); // três consultas em simultâneo
  }

  // Filtros
  const filters = document.getElementById('filters');
  if (filters) {
    const q = filters.querySelector('input'), sel = [...filters.querySelectorAll('select')], items = [...document.querySelectorAll('#findings .find')];
    const apply = () => { let n = 0; const t = q.value.toLowerCase().trim(); items.forEach(i => { const ok = (!t || i.textContent.toLowerCase().includes(t)) && sel.every(s => !s.value || i.dataset[s.dataset.f] === s.value); i.hidden = !ok; n += ok; }); document.getElementById('no-match').hidden = n > 0; };
    filters.addEventListener('input', apply);
  }
  document.getElementById('findings')?.addEventListener('click', async e => {
    const b = e.target.closest('[data-act]'); if (!b) return;
    const id = b.closest('[data-finding]').dataset.finding, act = b.dataset.act; b.disabled = true;
    try { await FTX.post(act === 'evidence' ? `/findings/${id}/evidence` : `/findings/${id}/review`, { action: act }); location.hash = 'resultados'; sessionStorage.setItem('y', scrollY); location.reload(); }
    catch (x) { b.disabled = false; FTX.notice(x.message); }
  });
  const y = sessionStorage.getItem('y'); sessionStorage.removeItem('y'); if (location.hash) requestAnimationFrame(() => scrollTo(0, +y || 0));

  // OCR local com Tesseract.js
  document.querySelectorAll('[data-ocr]').forEach(b => b.addEventListener('click', async () => {
    const out = document.getElementById('ocr-status'); b.disabled = true; out.textContent = 'A carregar o motor de OCR…';
    try {
      const dir = new URL(FTX.base + '/assets/vendor/tesseract', location.href).href;
      if (!window.Tesseract) await new Promise((ok, no) => { const s = document.createElement('script'); s.src = dir + '/tesseract.min.js'; s.onload = ok; s.onerror = () => no(new Error('Não foi possível carregar o OCR.')); document.head.append(s); });
      const w = await Tesseract.createWorker(['por', 'eng'], 1, { workerPath: dir + '/worker.min.js', corePath: dir, langPath: dir + '/lang', workerBlobURL: false, logger: m => { if (m.status === 'recognizing text') out.textContent = `A ler o texto: ${Math.round(m.progress * 100)} %`; } });
      const { data } = await w.recognize(b.dataset.src); await w.terminate();
      await FTX.post(`/investigations/${location.pathname.split('/').pop()}/ocr`, { file: b.dataset.ocr, text: data.text.trim(), confidence: Math.round(data.confidence) });
      location.hash = 'resultados'; location.reload();
    } catch (x) { out.textContent = x.message || 'O OCR falhou neste browser.'; b.disabled = false; }
  }));
})();
