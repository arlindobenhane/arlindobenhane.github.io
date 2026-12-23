<div class="graph-wrap" data-graph="<?= url("investigations/{$inv['id']}/graph.json") ?>">
    <div class="graph-bar"><button class="btn btn-ghost btn-sm" data-g="fit">Enquadrar</button><button class="btn btn-ghost btn-sm" data-g="layout">Reorganizar</button><button class="btn btn-ghost btn-sm" data-g="png">Guardar imagem</button><div class="form-check ms-1 mb-0"><input class="form-check-input" type="checkbox" id="g-soft" checked><label class="form-check-label small" for="g-soft">Mostrar indícios</label></div><div class="legend"></div></div>
    <div class="graph" role="img" aria-label="Grafo de relações"></div>
    <aside class="graph-side" aria-live="polite"><p class="muted">Selecione uma entidade ou ligação para ver o fundamento e a fonte.</p><p class="muted mt-2">Linha contínua: ligação documentada. Linha tracejada: indício.</p></aside>
</div>
