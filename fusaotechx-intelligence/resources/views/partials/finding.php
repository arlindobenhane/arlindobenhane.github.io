<?php
/* @var array $f */
$d = json_decode((string) $f['data'], true) ?: [];
$can = \App\Core\Auth::canWrite();
$local = null;
if ($f['module'] === 'image' && isset($d['ficheiro']) && in_array($f['category'], ['manipulacao', 'correspondencia', 'reversa'], true)) { $local = (int) $d['ficheiro']; }
?>
<article class="find <?= $f['review'] !== 'open' ? e($f['review']) : '' ?>" data-finding="<?= (int) $f['id'] ?>" data-module="<?= e($f['module']) ?>" data-assertion="<?= e($f['assertion']) ?>" data-severity="<?= e($f['severity']) ?>">
    <div>
        <h3><?= e($f['title']) ?></h3>
        <div class="meta">
            <span class="tag <?= e($f['assertion']) ?>"><?= e(assertion_label($f['assertion'])) ?></span>
            <?php if ($f['severity'] !== 'none'): ?><span class="tag <?= e($f['severity']) ?>"><i class="bi bi-exclamation-triangle" aria-hidden="true"></i>Severidade <?= e(mb_strtolower(severity_label($f['severity']))) ?><?= $f['acknowledged_at'] ? ', confirmada' : '' ?></span><?php endif ?>
            <?php if ($f['match_level']): ?><span class="small muted"><?= e($f['match_level']) ?></span><?php endif ?>
            <?php if ($f['ivalue']): ?><span class="small mono faint"><?= e(excerpt($f['ivalue'], 60)) ?></span><?php endif ?>
        </div>
        <?php if ($f['description']): $long = mb_strlen($f['description']) > 700; ?><div class="body pre"><?= e($long ? mb_substr($f['description'], 0, 600) . '…' : $f['description']) ?></div>
            <?php if ($long): ?><details><summary>Ver texto completo</summary><div class="body pre mt-2"><?= e($f['description']) ?></div></details><?php endif ?><?php endif ?>
        <?php if (isset($d['paleta'])): ?><div class="links"><?php foreach ($d['paleta'] as $c): if (preg_match('/^#[0-9a-f]{6}$/', $c['hex'])): ?><span class="small muted"><svg width="16" height="16" aria-hidden="true"><rect width="16" height="16" rx="3" fill="<?= $c['hex'] ?>"/></svg> <?= $c['hex'] ?> <?= (int) $c['share'] ?> %</span><?php endif; endforeach ?></div><?php endif ?>
        <?php $links = isset($d['ligacoes']) && is_array($d['ligacoes']) && !array_is_list($d['ligacoes']) ? array_filter($d['ligacoes'], 'safe_link') : [];
        $button = static fn ($n, $l) => '<a class="btn btn-ghost btn-sm" href="' . e($l) . '" target="_blank" rel="noopener noreferrer">' . e(excerpt((string) $n, 60)) . ' <i class="bi bi-box-arrow-up-right" aria-hidden="true"></i></a>';
        if ($links): ?><div class="links"><?php foreach (array_slice($links, 0, 24, true) as $n => $l) { echo $button($n, $l); } ?></div>
            <?php if (count($links) > 24): ?><details><summary>Ver mais <?= count($links) - 24 ?></summary><div class="links"><?php foreach (array_slice($links, 24, null, true) as $n => $l) { echo $button($n, $l); } ?></div></details><?php endif ?><?php endif ?>
        <?php if ($f['category'] === 'reversa' && $can && $local): ?><div class="links"><?php foreach (['tineye' => 'TinEye', 'lens' => 'Google Lens', 'bing' => 'Bing'] as $k => $n): ?><button class="btn btn-ghost btn-sm" data-reverse="<?= $local ?>" data-engine="<?= $k ?>">Enviar para <?= $n ?></button><?php endforeach ?></div><?php endif ?>
        <p class="src"><?= e($f['source_name']) ?>, <?= fmt_date($f['queried_at']) ?><?php if ($l = safe_link($f['source_url'])): ?> · <a href="<?= e($l) ?>" target="_blank" rel="noopener noreferrer">Abrir fonte</a><?php endif ?><?php if (!empty($f['reference'])): ?> · <a href="<?= url('investigations/' . $f['investigation_id']) ?>"><?= e($f['reference']) ?></a><?php endif ?></p>
        <?php if ($can && array_key_exists('evidence_id', $f) && empty($f['reference'])): ?><div class="ops">
            <?php if ($f['evidence_id']): ?><a class="btn btn-ghost btn-sm" href="<?= url('evidence/' . $f['evidence_id']) ?>"><i class="bi bi-archive"></i> <?= e($f['evidence_uid']) ?></a><?php elseif (!in_array($f['category'], ['manual', 'reversa'], true)): ?><button class="btn btn-ghost btn-sm" data-act="evidence">Registar como evidência</button><?php endif ?>
            <?php if (in_array($f['severity'], ['high', 'medium'], true) && !$f['acknowledged_at']): ?><button class="btn btn-ghost btn-sm" data-act="acknowledge">Confirmar alerta</button><?php endif ?>
            <button class="btn btn-ghost btn-sm" data-act="<?= $f['review'] === 'relevant' ? 'open' : 'relevant' ?>"><?= $f['review'] === 'relevant' ? 'Retirar destaque' : 'Relevante' ?></button>
            <button class="btn btn-ghost btn-sm" data-act="<?= $f['review'] === 'discarded' ? 'open' : 'discarded' ?>"><?= $f['review'] === 'discarded' ? 'Recuperar' : 'Descartar' ?></button>
        </div><?php endif ?>
    </div>
    <?php if ($f['image_url']): ?><a class="thumb" href="<?= e(safe_link($f['source_url']) ?? '#') ?>" target="_blank" rel="noopener noreferrer"><img src="<?= url('media/thumb/' . $f['id']) ?>" alt="Miniatura: <?= e(excerpt($f['title'], 80)) ?>" loading="lazy"></a>
    <?php elseif ($local && $f['category'] !== 'reversa'): ?><a class="thumb" href="<?= url("media/file/$local") ?>" target="_blank"><img src="<?= url("media/file/$local") ?>" alt="<?= e(excerpt($f['title'], 80)) ?>" loading="lazy"></a><?php endif ?>
</article>
