'use strict';
(() => {
  const wrap = document.querySelector('[data-graph]'); if (!wrap) return;
  // Quatro famílias de cor; a forma distingue os tipos dentro de cada família.
  const fam = { identidade: ['Identidade', '#8b6cf0'], infra: ['Infraestrutura', '#0e9bc4'], conteudo: ['Conteúdo', '#c98500'], ameaca: ['Ameaça', '#d9598c'] };
  const types = { name: ['identidade', 'ellipse'], organization: ['identidade', 'round-rectangle'], email: ['identidade', 'diamond'], phone: ['identidade', 'pentagon'], username: ['identidade', 'hexagon'], profile: ['identidade', 'round-tag'], domain: ['infra', 'ellipse'], ip: ['infra', 'round-rectangle'], certificate: ['infra', 'diamond'], asn: ['infra', 'hexagon'], url: ['conteudo', 'ellipse'], document: ['conteudo', 'round-rectangle'], image: ['conteudo', 'diamond'], hash: ['conteudo', 'hexagon'], threat: ['ameaca', 'triangle'] };
  const box = wrap.querySelector('.graph'), side = wrap.querySelector('.graph-side'), legend = wrap.querySelector('.legend');
  Object.values(fam).forEach(([n, c]) => { const s = document.createElement('span'); s.textContent = n; s.style.setProperty('--k', c); legend.append(s); });
  const el = (t, c, x) => { const n = document.createElement(t); if (c) n.className = c; if (x != null) n.textContent = x; return n; };
  let cy;
  const layout = () => cy.layout({ name: 'cose', animate: false, padding: 30, nodeRepulsion: () => 9000, idealEdgeLength: () => 80, gravity: .6, numIter: 1600, componentSpacing: 50, nodeDimensionsIncludeLabels: true }).run();
  const relation = (e, focus) => {
    const d = el('div', 'rel');
    d.append(el('strong', '', `${e.source().id() === focus?.id() ? '' : e.source().data('short') + ' '}${e.data('type')} ${e.target().id() === focus?.id() ? '' : e.target().data('short')}`), el('p', 'muted', e.data('why')));
    const p = el('p', 'small faint', (e.data('assertion') === 'fact' ? 'Documentada. ' : 'Indício. ') + e.data('src'));
    if (e.data('url')) { const a = el('a', '', ' Abrir fonte'); a.href = e.data('url'); a.target = '_blank'; a.rel = 'noopener noreferrer'; p.append(a); }
    d.append(p); return d;
  };
  const show = n => {
    side.replaceChildren(el('p', 'muted small', n.data('typeLabel') + (n.data('input') ? ', fornecido' : ', descoberto')), el('h3', 'mono mb-2', n.data('label')));
    for (const [k, v] of Object.entries(n.data('extra') || {})) if (v && typeof v !== 'object') side.append(el('p', 'small', `${k.replaceAll('_', ' ')}: ${v}`));
    n.connectedEdges(':visible').slice(0, 40).forEach(e => side.append(relation(e, n)));
  };
  const start = async () => {
    if (cy) { cy.resize(); return; }
    let data;
    try { const r = await fetch(wrap.dataset.graph, { headers: { Accept: 'application/json' } }); data = await r.json(); if (!r.ok) throw new Error(data.error); }
    catch (x) { box.append(el('div', 'empty', x.message || 'Não foi possível carregar o grafo.')); return; }
    if (!data.nodes.length) { box.append(el('div', 'empty', 'Ainda não há entidades para representar.')); return; }
    cy = cytoscape({
      container: box, elements: data, minZoom: .15, maxZoom: 3,
      style: [
        { selector: 'node', style: { 'background-color': n => fam[(types[n.data('type')] || ['conteudo'])[0]][1], shape: n => (types[n.data('type')] || [0, 'ellipse'])[1], width: 22, height: 22, label: 'data(short)', color: '#d5d7e6', 'font-size': 13, 'font-family': 'Archivo, sans-serif', 'text-valign': 'bottom', 'text-margin-y': 5, 'text-outline-color': '#11131f', 'text-outline-width': 2, 'min-zoomed-font-size': 7 } },
        { selector: 'node[?input]', style: { width: 34, height: 34, 'border-width': 3, 'border-color': '#e9eaf3', 'font-size': 15, 'font-weight': 600 } },
        { selector: 'edge', style: { width: 1.4, 'line-color': '#4a5070', 'target-arrow-color': '#4a5070', 'target-arrow-shape': 'triangle', 'arrow-scale': .8, 'curve-style': 'bezier' } },
        { selector: 'edge[assertion="indication"]', style: { 'line-style': 'dashed' } },
        { selector: '.dim', style: { opacity: .15 } },
        { selector: 'edge.on', style: { 'line-color': '#4fcdec', 'target-arrow-color': '#4fcdec', width: 2, label: 'data(type)', 'font-size': 11, color: '#e9eaf3', 'text-rotation': 'autorotate', 'text-outline-color': '#11131f', 'text-outline-width': 2 } },
      ],
    });
    layout();
    cy.on('tap', 'node', e => { cy.elements().removeClass('on dim'); const h = e.target.closedNeighborhood(); cy.elements().not(h).addClass('dim'); e.target.connectedEdges().addClass('on'); show(e.target); });
    cy.on('tap', 'edge', e => { cy.elements().removeClass('on dim'); e.target.addClass('on'); side.replaceChildren(relation(e.target)); });
    cy.on('tap', e => { if (e.target === cy) cy.elements().removeClass('on dim'); });
    window.ftxGraph = cy;
  };
  wrap.addEventListener('click', e => {
    const g = e.target.closest('[data-g]')?.dataset.g; if (!g || !cy) return;
    if (g === 'fit') cy.fit(undefined, 40);
    if (g === 'layout') layout();
    if (g === 'png') { const a = document.createElement('a'); a.href = URL.createObjectURL(cy.png({ output: 'blob', scale: 2, full: true, bg: '#11131f' })); a.download = 'grafo.png'; a.click(); }
  });
  wrap.querySelector('#g-soft').addEventListener('change', e => cy?.edges('[assertion="indication"]').style('display', e.target.checked ? 'element' : 'none'));
  const panel = wrap.closest('[role=tabpanel]');
  if (panel) { new MutationObserver(() => { if (!panel.hidden) start(); }).observe(panel, { attributes: true, attributeFilter: ['hidden'] }); if (!panel.hidden) start(); } else start();
})();
