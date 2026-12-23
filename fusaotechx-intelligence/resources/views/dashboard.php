<?php
$n = static fn ($k) => (int) ($by[$k] ?? 0);
$late = !$lastCron || strtotime($lastCron) < time() - 600;
?>
<div class="head"><div><h1>Visão geral</h1></div></div>
<?php if ($late && \App\Core\Auth::isAdmin()): ?><div class="notice warn">O cron ainda não correu<?= $lastCron ? ' desde ' . fmt_date($lastCron) : '' ?>. As investigações avançam apenas com a página aberta. <a href="<?= url('settings#manutencao') ?>">Ver como configurar</a></div><?php endif ?>
<div class="tally">
    <a href="<?= url('investigations') ?>"><b class="num"><?= $total ?></b>Investigações</a>
    <a href="<?= url('investigations?status=processing') ?>"><b class="num"><?= $n('processing') + $n('pending') ?></b>Em execução</a>
    <a href="<?= url('investigations?status=completed') ?>"><b class="num"><?= $n('completed') ?></b>Concluídas</a>
    <a href="<?= url('investigations?status=review') ?>"><b class="num"><?= $n('review') ?></b>Para rever</a>
    <a href="<?= url('investigations?status=partial') ?>"><b class="num"><?= $n('partial') + $n('failed') ?></b>Parciais ou falhadas</a>
    <div><b class="num"><?= $indicators ?></b>Indicadores</div>
    <a href="<?= url('evidence') ?>"><b class="num"><?= $evidence ?></b>Evidências</a>
    <div class="<?= $alertCount ? 'hot' : '' ?>"><b class="num"><?= $alertCount ?></b>Alertas abertos</div>
</div>
<div class="cols">
    <section class="panel c7"><h2>Investigações iniciadas nos últimos 30 dias</h2>
        <div class="chart"><canvas data-chart="days" role="img" aria-label="Investigações por dia"></canvas></div>
        <details><summary>Ver tabela</summary><table class="tbl"><thead><tr><th>Dia</th><th>Investigações</th></tr></thead><tbody><?php foreach (array_filter($days) as $d => $v): ?><tr><td><?= fmt_date($d, 'd/m/Y') ?></td><td><?= $v ?></td></tr><?php endforeach ?></tbody></table></details></section>
    <section class="panel c5"><h2>Alertas de segurança</h2>
        <?php if (!$alerts): ?><p class="muted">Sem alertas por confirmar.</p><?php else: ?><ul class="rows"><?php foreach ($alerts as $a): ?><li><div class="line"><a href="<?= url("investigations/{$a['inv']}#resultados") ?>"><?= e($a['title']) ?></a><span class="tag <?= e($a['severity']) ?>"><?= e(severity_label($a['severity'])) ?></span></div><p class="small muted"><span class="mono"><?= e(excerpt($a['value'], 50)) ?></span> · <?= e($a['source_name']) ?></p></li><?php endforeach ?></ul><?php endif ?></section>
    <section class="panel c7"><h2>Indicadores com localização aproximada</h2>
        <svg class="map" viewBox="0 20 1000 415" role="img" aria-label="Mapa com <?= count($points) ?> indicadores"><path d="<?= e(file_get_contents(base_path('public/assets/img/world-path.txt'))) ?>"/>
        <?php foreach ($points as $p): ?><a href="<?= url('investigations?q=' . rawurlencode($p['ref'])) ?>"><circle cx="<?= round(($p['lon'] + 180) / 360 * 1000, 1) ?>" cy="<?= round((90 - $p['lat']) / 180 * 500, 1) ?>" r="6"><title><?= e($p['label'] . ': ' . $p['place']) ?></title></circle></a><?php endforeach ?></svg>
        <p class="small muted mt-2"><?= $points ? 'Zona do operador de rede ou coordenadas gravadas em imagens, nunca a posição de uma pessoa.' : 'Aparecerão aqui IPs e imagens com coordenadas.' ?></p></section>
    <section class="panel c5"><h2>Tipos de indicador</h2><?php if ($types): ?><div class="chart"><canvas data-chart="types" role="img" aria-label="Indicadores por tipo"></canvas></div><?php else: ?><p class="muted">Ainda não há indicadores.</p><?php endif ?></section>
    <section class="panel flush c7"><div class="panel-h"><h2>Investigações recentes</h2><a class="small" href="<?= url('investigations') ?>">Ver todas</a></div>
        <?php if (!$recent): ?><div class="empty">Ainda não há investigações.<?php if (\App\Core\Auth::canWrite()): ?><br><a class="btn btn-main" href="<?= url('investigations/new') ?>">Iniciar a primeira</a><?php endif ?></div>
        <?php else: ?><div class="scroll-x"><table class="tbl"><tbody><?php foreach ($recent as $r): ?><tr><td><a href="<?= url('investigations/' . $r['id']) ?>"><?= e($r['title']) ?></a><br><span class="small faint"><?= e($r['reference']) ?></span></td><td><span class="tag <?= e($r['status']) ?>"><?= e(status_label($r['status'])) ?></span></td><td class="small muted text-nowrap"><?= fmt_date($r['created_at']) ?></td></tr><?php endforeach ?></tbody></table></div><?php endif ?></section>
    <section class="panel c5"><h2>Atividade recente</h2><ul class="rows"><?php foreach ($activity as $l): ?><li class="small"><div class="line"><span><?= e(audit_label($l['action'])) ?><?= $l['target'] ? ': ' . e(excerpt($l['target'], 40)) : '' ?></span><span class="faint text-nowrap"><?= fmt_date($l['created_at'], 'd/m H:i') ?></span></div></li><?php endforeach ?></ul></section>
</div>
<script type="application/json" id="chart-data"><?= json_encode(['days' => ['labels' => array_map(static fn ($d) => date('d/m', strtotime($d)), array_keys($days)), 'values' => array_values($days), 'name' => 'Investigações'], 'types' => ['labels' => array_map(static fn ($t) => type_label($t['type']), $types), 'values' => array_map('intval', array_column($types, 'n')), 'name' => 'Indicadores']], JSON_HEX_TAG | JSON_HEX_AMP) ?></script>
<script src="<?= asset('vendor/chartjs/chart.umd.js') ?>" defer></script><script src="<?= asset('js/charts.js') ?>" defer></script>
