<div class="head"><div><h1>Grafo de relações</h1><p>Cada ligação tem fonte e explicação. Nomes ou nomes de utilizador iguais não geram relações entre pessoas.</p></div></div>
<?php if (!$inv): ?><div class="panel empty">Ainda não há investigações para representar.</div><?php else: ?>
<form class="filters"><select class="form-select" name="inv" data-submit aria-label="Investigação" style="max-width:100%"><?php foreach ($options as $o): ?><option value="<?= (int) $o['id'] ?>"<?= (int) $o['id'] === (int) $inv['id'] ? ' selected' : '' ?>><?= e($o['reference'] . ' · ' . excerpt($o['title'], 60)) ?></option><?php endforeach ?></select><a class="btn btn-ghost" href="<?= url('investigations/' . $inv['id']) ?>">Abrir investigação</a></form>
<?php require base_path('resources/views/partials/graph.php') ?>
<script src="<?= asset('vendor/cytoscape/cytoscape.min.js') ?>" defer></script><script src="<?= asset('js/graph.js') ?>" defer></script><?php endif ?>
