<?php $vals = $old['value'] ?? ['']; $tps = $old['type'] ?? []; $vals = $vals ?: [''];
$types = array_filter(config('indicators'), static fn ($t) => empty($t['internal']) && empty($t['file'])); ?>
<div class="head"><div><h1>Nova investigação</h1><p>Indique um ou vários elementos. A plataforma escolhe as fontes, executa as consultas e cruza os resultados.</p></div></div>
<form method="post" action="<?= url('investigations') ?>" enctype="multipart/form-data" class="cols" data-busy>
    <?= csrf_field() ?>
    <div class="c8 stack">
        <section class="panel"><h2>Indicadores</h2>
            <div id="indicators"><?php foreach ($vals as $i => $v): ?><div class="ind-row"><select class="form-select" name="type[]" aria-label="Tipo de indicador"><option value="auto">Reconhecer tipo</option><?php foreach ($types as $k => $t): ?><option value="<?= $k ?>" data-ph="<?= e($t['placeholder']) ?>"<?= ($tps[$i] ?? '') === $k ? ' selected' : '' ?>><?= e($t['label']) ?></option><?php endforeach ?></select><input class="form-control" name="value[]" value="<?= e(is_string($v) ? $v : '') ?>" aria-label="Valor" placeholder="Nome, email, telefone, nome de utilizador, domínio, IP…" autocomplete="off"><button type="button" class="btn btn-ghost btn-icon" data-remove aria-label="Remover indicador"><i class="bi bi-x-lg"></i></button></div><?php endforeach ?></div>
            <button type="button" class="btn btn-ghost btn-sm" id="add-indicator"><i class="bi bi-plus-lg"></i> Acrescentar indicador</button>
            <p class="hint">Um nome sozinho devolve homónimos. Junte uma organização, um email ou um nome de utilizador para resultados mais úteis.</p></section>
        <section class="panel"><h2>Fotografias e documentos</h2>
            <label class="drop"><i class="bi bi-cloud-arrow-up" aria-hidden="true"></i>Escolha ou arraste ficheiros<br><span class="small">JPG, PNG, WEBP, GIF, PDF, DOCX, TXT ou CSV, até <?= fmt_bytes(config('app.upload_max')) ?> cada</span><input type="file" name="files[]" multiple accept=".jpg,.jpeg,.png,.webp,.gif,.pdf,.docx,.txt,.csv"><ul></ul></label></section>
    </div>
    <div class="c4"><section class="panel">
        <div class="field"><label class="form-label" for="title">Título</label><input class="form-control" id="title" name="title" maxlength="200" value="<?= e($old['title'] ?? '') ?>" placeholder="Opcional"></div>
        <div class="field"><label class="form-label" for="objective">Objetivo</label><textarea class="form-control" id="objective" name="objective" rows="4" placeholder="O que pretende esclarecer?"><?= e($old['objective'] ?? '') ?></textarea></div>
        <?php require base_path('resources/views/partials/purpose.php') ?>
        <button class="btn btn-main w-100">INICIAR INVESTIGAÇÃO</button>
    </section></div>
</form>
