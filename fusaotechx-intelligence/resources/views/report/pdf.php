<?php
use App\Engines\Rules;
use App\Services\Settings;
$link = static fn ($u, $t = null) => safe_link($u) ? '<a href="' . e($u) . '">' . e(excerpt($t ?? $u, 90)) . '</a>' : e($t ?? '—');
$list = static function (array $items) {
    if (!$items) { echo '<p class="muted">Nada a registar.</p>'; return; }
    foreach ($items as $x) {
        echo '<p class="item"><strong>' . e($x['text']) . '</strong><br>' . e($x['basis'] ?? $x['detail'] ?? '') . (!empty($x['source']) ? ' <span class="muted">Fonte: ' . e($x['source']) . '.</span>' : '') . '</p>';
    }
};
$infra = array_filter($findings, static fn ($f) => in_array($f['module'], ['domain', 'ip', 'url'], true) && $f['severity'] === 'none');
$threat = array_filter($findings, static fn ($f) => $f['severity'] !== 'none');
$rest = array_filter($findings, static fn ($f) => !in_array($f['module'], ['domain', 'ip', 'url'], true) && $f['severity'] === 'none' && !in_array($f['category'], ['manual', 'reversa'], true));
$block = static function (array $rows) use ($link) {
    if (!$rows) { echo '<p class="muted">Sem resultados nesta secção.</p>'; }
    foreach ($rows as $f) { ?>
        <div class="finding">
            <p class="ft"><?= e($f['title']) ?></p>
            <p class="tags"><?= e(mb_strtoupper(assertion_label($f['assertion']))) ?><?= $f['severity'] !== 'none' ? ' · Severidade ' . e(mb_strtolower(severity_label($f['severity']))) : '' ?><?= $f['match_level'] ? ' · ' . e($f['match_level']) : '' ?> · <?= e(excerpt($f['ivalue'], 60)) ?></p>
            <?php if ($f['description']): ?><p><?= nl2br(e(mb_substr($f['description'], 0, 1200))) ?></p><?php endif ?>
            <?php $d = in_array($f['category'], ['presenca', 'documentos'], true) ? (json_decode((string) $f['data'], true)['ligacoes'] ?? []) : []; if ($d): ?><p class="src"><?php foreach (array_slice($d, 0, 80, true) as $n => $l) { echo e(excerpt((string) $n, 60)) . ': ' . $link($l) . '<br>'; } ?></p><?php endif ?>
            <p class="src"><?= e($f['source_name']) ?>, consultado em <?= fmt_date($f['queried_at']) ?><?= $f['source_url'] ? ' · ' . $link($f['source_url']) : '' ?></p>
        </div>
    <?php }
};
?>
<!DOCTYPE html>
<html lang="pt"><head><meta charset="utf-8"><title><?= e($i['reference']) ?></title>
<style>
@page { margin: 54px 42px 58px; }
body { font: 9pt/1.45 "DejaVu Sans"; color: #1b1d2a; margin: 0; }
h1 { font-size: 23pt; line-height: 1.15; margin: 0 0 10px; }
h2 { font-size: 13pt; margin: 26px 0 8px; padding-top: 7px; border-top: 2px solid #6C3CE1; page-break-after: avoid; }
h3 { font-size: 10pt; margin: 14px 0 4px; page-break-after: avoid; }
p { margin: 0 0 6px; } a { color: #4a22ad; text-decoration: none; word-wrap: break-word; }
table { width: 100%; border-collapse: collapse; margin: 4px 0 10px; } th { text-align: left; font-size: 7.5pt; color: #5b5f70; border-bottom: 1px solid #1b1d2a; padding: 3px 6px 3px 0; }
td { padding: 4px 6px 4px 0; border-bottom: 1px solid #dcdee6; vertical-align: top; font-size: 8pt; word-wrap: break-word; }
.muted { color: #6b6f80; } .cover { height: 940px; position: relative; page-break-after: always; }
.band { background: #0c0d18; color: #fff; padding: 22px 26px; margin: -54px -42px 170px; } .band b { font-size: 14pt; } .band span { color: #b7a5f3; font-size: 8.5pt; }
.meta td:first-child { width: 120px; color: #5b5f70; } .foot { position: absolute; bottom: 10px; font-size: 8pt; color: #5b5f70; }
.finding { margin: 0 0 11px; padding: 0 0 7px; border-bottom: 1px solid #e4e6ee; page-break-inside: avoid; } .ft { font-weight: bold; font-size: 9.5pt; margin: 0; } .tags { font-size: 7pt; color: #4a22ad; margin: 1px 0 4px; } .src { font-size: 7pt; color: #6b6f80; margin: 0; }
.item { padding-left: 9px; border-left: 2px solid #c9bdf4; } .notice { background: #fff4de; padding: 8px 10px; } .img { width: 31%; display: inline-block; vertical-align: top; margin: 0 1.5% 12px 0; font-size: 7pt; } .img img { max-width: 100%; max-height: 130px; }
.mono { font-family: "DejaVu Sans Mono"; font-size: 6.6pt; }
</style></head><body>
<div class="cover">
    <div class="band"><b>FUSÃOTECHX INTELLIGENCE</b><br><span>Investigar. Correlacionar. Compreender.</span></div>
    <p class="muted">Relatório de investigação digital</p>
    <h1><?= e($i['title']) ?></h1>
    <table class="meta">
        <tr><td>Referência</td><td><?= e($i['reference']) ?></td></tr>
        <tr><td>Âmbito</td><td><?= e($i['kind']) ?></td></tr>
        <tr><td>Investigador</td><td><?= e($i['author']) ?></td></tr>
        <tr><td>Início</td><td><?= fmt_date($i['created_at']) ?></td></tr>
        <tr><td>Relatório emitido</td><td><?= date('d/m/Y H:i') ?></td></tr>
        <tr><td>Estado</td><td><?= e(status_label($i['status'])) ?><?= $partial ? ' · INVESTIGAÇÃO PARCIAL' : '' ?></td></tr>
    </table>
    <p class="foot"><?= e(Settings::get('org_name')) ?><br><?= e(Settings::get('report_footer')) ?></p>
</div>

<h2 style="margin-top:0">1. Identificação e objetivo</h2>
<p><?= nl2br(e($i['objective'] ?: 'Objetivo não indicado pelo investigador.')) ?></p>
<p><strong>Finalidade ou base declarada:</strong> <?= e($i['legal_basis'] ?: 'não indicada') ?></p>
<h3>Resumo</h3>
<p><?= e($a['summary'] ?? 'A análise ainda não foi executada.') ?></p>
<?php if ($partial): ?><p class="notice"><strong>INVESTIGAÇÃO PARCIAL.</strong> Uma ou mais fontes não responderam. Consulte a secção Limitações.</p><?php endif ?>

<h2>2. Metodologia</h2>
<p>A plataforma consulta fontes públicas e APIs autorizadas segundo regras fixas, sem recurso a inteligência artificial. Cada consulta fica registada com data, fonte e desfecho. As afirmações são classificadas em facto confirmado (resposta direta de fonte autoritativa), indício (resultado técnico que exige interpretação), hipótese (dedução com base indicada) e não verificado (ligação ao alvo não demonstrada).</p>
<table><tr><th>Indicador</th><th>Regras aplicadas</th></tr>
<?php foreach ($indicators as $n): $why = array_column(Rules::matching($n['type'], $n['value'], (int) $n['depth']), 'why'); if (!$why) { continue; } ?>
<tr><td style="width:32%"><?= e(excerpt($n['value'], 60)) ?></td><td><?= e(implode(' ', $why)) ?></td></tr>
<?php endforeach ?></table>

<h2>3. Indicadores</h2>
<table><tr><th>Tipo</th><th>Valor</th><th>Origem</th></tr>
<?php foreach ($indicators as $n): ?><tr><td><?= e(type_label($n['type'])) ?></td><td><?= e(excerpt($n['value'], 120)) ?></td><td><?= e($n['origin'] === 'input' ? 'Fornecido' : ($n['origin'] === 'suggested' ? 'Acrescentado pelo investigador' : $n['origin_note'])) ?></td></tr><?php endforeach ?></table>

<h2>4. Fontes consultadas</h2>
<table><tr><th>Fonte</th><th>Desfecho</th><th>Consultas</th><th>Última</th></tr>
<?php foreach ($sources as $s): ?><tr><td><?= e($s['source_name']) ?></td><td><?= e(outcome_label($s['outcome'])) ?></td><td><?= (int) $s['n'] ?></td><td><?= fmt_date($s['last_at']) ?></td></tr><?php endforeach ?></table>

<h2>5. Indicadores de ameaça e alertas</h2>
<?php $block($threat) ?>
<h2>6. Infraestrutura</h2>
<?php $block($infra) ?>
<h2>7. Presença pública e outros resultados</h2>
<?php $block($rest) ?>
<?php if ($omitted): ?><p class="muted">Foram omitidos <?= $omitted ?> resultados de menor relevância, disponíveis na plataforma.</p><?php endif ?>

<?php if ($images): ?><h2>8. Elementos visuais</h2>
<?php foreach ($images as $m): ?><div class="img"><img src="<?= $m['src'] ?>" alt=""><br><?= e(excerpt($m['caption'], 80)) ?><br><span class="muted"><?= e($m['source']) ?></span><?= $m['url'] ? '<br>' . $link($m['url'], 'Ver original') : '' ?></div><?php endforeach ?>
<p class="muted">As imagens pertencem aos respetivos titulares e são reproduzidas como referência. A plataforma não identifica pessoas pelo rosto.</p><?php endif ?>

<h2>9. Correlações</h2>
<?php foreach ($a['correlations']['paths'] ?? [] as $p): ?>
<h3><?= e($p['from']) ?> e <?= e($p['to']) ?></h3>
<?php foreach ($p['steps'] as $s): ?><p class="item"><?= e($s['from']) ?> → <em><?= e($s['type']) ?></em> → <?= e($s['to']) ?><br><span class="muted"><?= e($s['why']) ?> Fonte: <?= e($s['source']) ?>.</span></p><?php endforeach ?>
<?php endforeach ?>
<?php if ($relations): ?><table><tr><th>Origem</th><th>Relação</th><th>Destino</th><th>Fundamento</th></tr>
<?php foreach ($relations as $r): ?><tr><td><?= e(excerpt($r['a_label'], 50)) ?></td><td><?= e($r['type']) ?></td><td><?= e(excerpt($r['b_label'], 50)) ?></td><td><?= e($r['explanation']) ?> <span class="muted">(<?= e($r['source_name']) ?><?= $r['assertion'] === 'indication' ? ', indício' : '' ?>)</span></td></tr><?php endforeach ?></table>
<?php else: ?><p class="muted">Não foram encontradas relações tecnicamente documentadas.</p><?php endif ?>

<h2>10. Evidências</h2>
<table><tr><th>Identificador</th><th>Descrição</th><th>Recolha</th><th>SHA-256</th></tr>
<?php foreach ($evidence as $v): ?><tr><td style="white-space:nowrap"><?= e($v['uid']) ?></td><td><?= e(excerpt($v['description'], 90)) ?><?= $v['notes'] ? '<br><em>' . e(excerpt($v['notes'], 300)) . '</em>' : '' ?></td><td><?= fmt_date($v['collected_at']) ?></td><td class="mono"><?= e(implode(' ', str_split((string) $v['sha256'], 32))) ?></td></tr><?php endforeach ?></table>

<h2>11. Limitações</h2>
<?php $list($a['gaps'] ?? []) ?>
<p>A ausência de resultados numa fonte não prova que o elemento não exista. A localização por IP é aproximada. Nomes e nomes de utilizador iguais não identificam uma pessoa.</p>

<h2>12. Conclusões</h2>
<h3>Contradições</h3><?php $list($a['contradictions'] ?? []) ?>
<h3>Hipóteses</h3><?php $list($a['hypotheses'] ?? []) ?>
<h3>Informações não verificadas</h3><?php $list($a['unverified'] ?? []) ?>
<p>As conclusões finais cabem ao investigador, que deve validar cada hipótese antes de a usar.</p>

<h2>Anexo. Ligações originais</h2>
<?php $seen = []; foreach ($findings as $f) { if ($f['source_url'] && !isset($seen[$f['source_url']])) { $seen[$f['source_url']] = 1; echo '<p class="src">' . $link($f['source_url'], $f['source_url']) . '</p>'; } } ?>
</body></html>
