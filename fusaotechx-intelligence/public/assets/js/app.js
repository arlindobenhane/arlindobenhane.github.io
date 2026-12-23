'use strict';
const FTX = {
  base: document.querySelector('meta[name=base]')?.content ?? '',
  csrf: document.querySelector('meta[name=csrf]')?.content ?? '',
  async post(path, data = {}) {
    const r = await fetch(FTX.base + path, { method: 'POST', headers: { 'X-CSRF-Token': FTX.csrf, Accept: 'application/json' }, body: new URLSearchParams(data) });
    const j = await r.json().catch(() => ({ error: 'O servidor devolveu uma resposta inesperada.' }));
    if (!r.ok) throw new Error(j.error || 'O pedido falhou.');
    return j;
  },
  notice(text, type = 'error') {
    const n = document.createElement('div');
    n.className = 'notice ' + type; n.setAttribute('role', 'alert'); n.textContent = text;
    document.querySelector('.main').prepend(n);
    n.scrollIntoView({ block: 'center' });
  },
};

const side = document.getElementById('side'), menu = document.getElementById('menu');
const toggle = open => { side.classList.toggle('open', open); menu.setAttribute('aria-expanded', open); };
menu?.addEventListener('click', e => { e.stopPropagation(); toggle(!side.classList.contains('open')); });
document.addEventListener('click', e => { if (side?.classList.contains('open') && !side.contains(e.target)) toggle(false); });
document.addEventListener('keydown', e => { if (e.key === 'Escape' && side?.classList.contains('open')) { toggle(false); menu.focus(); } });

document.querySelectorAll('[data-submit]').forEach(s => s.addEventListener('change', () => s.form.submit()));
document.querySelectorAll('form[data-confirm]').forEach(f => f.addEventListener('submit', e => { if (!confirm(f.dataset.confirm)) e.preventDefault(); }));
document.querySelectorAll('form[data-busy]').forEach(f => f.addEventListener('submit', () => {
  document.querySelectorAll(`button[form="${f.id}"]`).forEach(b => { b.disabled = true; });
  f.querySelectorAll('button:not([type=button])').forEach(b => { b.disabled = true; b.textContent = 'A processar…'; });
}));
window.addEventListener('pageshow', e => { if (e.persisted) location.reload(); });

// Indicadores repetíveis
const list = document.getElementById('indicators');
if (list) {
  document.getElementById('add-indicator').addEventListener('click', () => {
    if (list.children.length >= 20) return;
    const row = list.firstElementChild.cloneNode(true);
    row.querySelector('input').value = ''; row.querySelector('select').selectedIndex = 0;
    list.append(row); row.querySelector('input').focus();
  });
  list.addEventListener('click', e => {
    const b = e.target.closest('[data-remove]'); if (!b) return;
    if (list.children.length > 1) b.closest('.ind-row').remove(); else b.closest('.ind-row').querySelector('input').value = '';
  });
  list.addEventListener('change', e => { if (e.target.matches('select')) e.target.closest('.ind-row').querySelector('input').placeholder = e.target.selectedOptions[0].dataset.ph || 'Nome, email, telefone, username, domínio, IP…'; });
}
document.querySelectorAll('.drop').forEach(d => {
  const input = d.querySelector('input'), ul = d.querySelector('ul');
  input.addEventListener('change', () => ul.replaceChildren(...[...input.files].map(f => { const li = document.createElement('li'); li.textContent = `${f.name} (${(f.size / 1048576).toFixed(1)} MB)`; return li; })));
  ['dragenter', 'dragover'].forEach(t => d.addEventListener(t, () => d.classList.add('over')));
  ['dragleave', 'drop'].forEach(t => d.addEventListener(t, () => d.classList.remove('over')));
});
document.querySelectorAll('.thumb img').forEach(i => { const drop = () => i.closest('.thumb').remove(); if (i.complete && i.src && !i.naturalWidth && i.loading !== 'lazy') drop(); i.addEventListener('error', drop); });

// Pesquisa reversa: a imagem só sai da plataforma depois de confirmação
document.addEventListener('click', async e => {
  const b = e.target.closest('[data-reverse]'); if (!b) return;
  if (!confirm('A imagem ficará acessível durante 15 minutos através de uma ligação temporária e será lida pelo motor externo. Continuar?')) return;
  const w = window.open('about:blank', '_blank');
  try { const r = await FTX.post('/media/reverse/' + b.dataset.reverse, { engine: b.dataset.engine }); if (w) { w.opener = null; w.location = r.url; } }
  catch (x) { w?.close(); FTX.notice(x.message); }
});
