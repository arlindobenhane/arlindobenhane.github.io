<h1><?= $status === 404 ? 'Não encontrado' : ($status === 403 ? 'Sem permissão' : 'Não foi possível concluir') ?></h1>
<p class="muted mt-2 mb-4"><?= e($message) ?></p>
<a class="btn btn-main" href="<?= url() ?>">Voltar ao início</a>
