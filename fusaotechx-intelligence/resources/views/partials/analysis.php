<?php
/* @var array $a análise · $inv */
$can = \App\Core\Auth::canWrite();
$sec = static function (string $title, string $tag, array $items, string $none) { ?>
    <section class="panel"><div class="panel-h"><h2><?= e($title) ?></h2><span class="tag <?= $items ? $tag : '' ?>"><?= count($items) ?></span></div>
    <?php if (!$items): ?><p class="muted"><?= e($none) ?></p><?php else: ?><ul class="claims"><?php foreach ($items as $x): ?><li><strong><?= e($x['text']) ?></strong><?php if (!empty($x['severity']) && $x['severity'] !== 'none'): ?> <span class="tag <?= e($x['severity']) ?>"><?= e(severity_label($x['severity'])) ?></span><?php endif ?><?php if (!empty($x['strength'])): ?> <span class="small faint">Base <?= e($x['strength']) ?></span><?php endif ?>
        <p><?= e($x['basis'] ?? $x['detail'] ?? '') ?></p><?php if (!empty($x['source'])): ?><p class="small faint"><?= e($x['source']) ?><?= !empty($x['about']) ? ' · ' . e($x['about']) : '' ?></p><?php endif ?></li><?php endforeach ?></ul><?php endif ?></section>
<?php }; ?>
<div class="stack">
    <section class="panel"><h2>Resumo</h2><p class="lead-text"><?= e($a['summary']) ?></p></section>
    <div class="cols" style="margin:0"><div class="c6 stack"><?php $sec('Factos confirmados', 'fact', $a['facts'], 'Nenhuma fonte autoritativa respondeu com dados.'); $sec('Informações não verificadas', '', $a['unverified'], 'Nada por verificar.') ?></div>
    <div class="c6 stack"><?php $sec('Indícios', 'indication', $a['indications'], 'Sem alertas.'); $sec('Hipóteses', 'hypothesis', $a['hypotheses'], 'Os dados não sustentam nenhuma hipótese.'); $sec('Contradições', 'medium', $a['contradictions'], 'Não foram detetadas contradições.'); $sec('Lacunas', '', $a['gaps'], 'Todas as fontes responderam.') ?></div></div>
    <?php $c = $a['correlations']; if ($c['paths'] || $c['shared'] || $c['cases']): ?><section class="panel"><h2>Correlações</h2><ul class="claims">
        <?php foreach ($c['paths'] as $p): ?><li><strong><span class="mono"><?= e($p['from']) ?></span> e <span class="mono"><?= e($p['to']) ?></span></strong><ol class="chain"><?php foreach ($p['steps'] as $s): ?><li><span class="mono"><?= e($s['from']) ?></span> <span class="muted"><?= e($s['type']) ?></span> <span class="mono"><?= e($s['to']) ?></span><p><?= e($s['why']) ?> <?= e($s['source']) ?>.</p></li><?php endforeach ?></ol></li><?php endforeach ?>
        <?php foreach (array_slice($c['shared'], 0, 12) as $s): ?><li><strong><?= e(type_label($s['type'])) ?> <span class="mono"><?= e($s['label']) ?></span></strong><p>Ligado a <?= e(implode(', ', $s['linked'])) ?>.</p></li><?php endforeach ?>
        <?php foreach ($c['cases'] as $s): ?><li><strong><span class="mono"><?= e($s['label']) ?></span> já aparece noutra investigação</strong><p><a href="<?= url('investigations/' . $s['id']) ?>"><?= e($s['reference']) ?></a> <?= e($s['title']) ?></p></li><?php endforeach ?>
    </ul></section><?php endif ?>
    <?php if ($a['suggestions']): ?><section class="panel"><h2>Próximas consultas sugeridas</h2><ul class="claims" style="max-width:none"><?php foreach ($a['suggestions'] as $s): ?><li class="sugg" style="max-width:none"><div><span class="muted"><?= e(type_label($s['type'])) ?></span> <strong class="mono"><?= e($s['value']) ?></strong><p><?= e($s['why']) ?></p></div>
        <?php if ($can): ?><form method="post" action="<?= url("investigations/{$inv['id']}/indicators") ?>"><?= csrf_field() ?><input type="hidden" name="type" value="<?= e($s['type']) ?>"><input type="hidden" name="value" value="<?= e($s['value']) ?>"><button class="btn btn-ghost btn-sm">Investigar</button></form><?php endif ?></li><?php endforeach ?></ul></section><?php endif ?>
</div>
