<?php
/* @var array $t @var array $bases @var array $dir */
$use = ['dados' => 'Base de dados do projeto', 'codigo' => 'Código adaptado para PHP', 'metodo' => 'Mesma técnica, código próprio'];
$links = array_sum(array_map('count', $dir));
$num = static fn (int $n) => number_format($n, 0, ',', ' ');
?>
<div class="head"><div><h1>Ferramentas</h1><p><?= count($t['integradas']) ?> ferramentas de código aberto do GitHub, adaptadas para funcionar aqui. Não é preciso abri-las: cada investigação usa sozinha as que se aplicam ao indicador.</p></div></div>
<div class="tabs" role="tablist"><?php foreach (['integradas' => ['Integradas', count($t['integradas'])], 'diretorio' => ['Diretório externo', $links], 'fora' => ['Não incluídas', null]] as $k => [$l, $n]): ?><button role="tab" id="t-<?= $k ?>" aria-controls="<?= $k ?>" aria-selected="false"><?= $l ?><?= $n !== null ? "<span class=\"n\">$n</span>" : '' ?></button><?php endforeach ?></div>

<section role="tabpanel" id="integradas" aria-labelledby="t-integradas" hidden>
    <div class="panel mb-3"><h2>O que as bases reconhecem</h2><p class="mb-0"><?= $num($bases['nomes-whatsmyname'] + $bases['nomes-sherlock-maigret']) ?> sites com perfis, <?= $num($bases['tecnologias']) ?> tecnologias, <?= $num($bases['firewalls']) ?> firewalls, <?= $num($bases['bibliotecas']) ?> bibliotecas com falhas conhecidas e <?= $num($bases['segredos']) ?> tipos de credencial.</p></div>
    <div class="panel flush"><?php foreach ($t['integradas'] as [$name, $repo, $lic, $how, $what]): ?><article class="find"><div><h3><?= e($name) ?></h3><div class="body"><?= e($what) ?></div><p class="src"><?= e($use[$how]) ?> · Licença <?= e($lic) ?> · <a href="https://github.com/<?= e($repo) ?>" target="_blank" rel="noopener noreferrer"><?= e($repo) ?></a></p></div></article><?php endforeach ?></div>
    <p class="hint mt-3">Os dados foram convertidos e filtrados: ficaram de fora sites de conteúdo adulto, encontros, saúde, política e religião. O catálogo derivado do WhatsMyName mantém a licença CC BY-SA 4.0.</p>
</section>

<section role="tabpanel" id="diretorio" aria-labelledby="t-diretorio" hidden>
    <p>Sites externos do OSINT Framework, para abrir quando precisar de ir mais longe. Não são consultados pela plataforma nem verificados por ela.</p>
    <div class="filters" id="dir-filter"><input class="form-control" type="search" placeholder="Procurar no diretório" aria-label="Procurar no diretório"></div>
    <div class="panel flush" id="dir"><?php foreach ($dir as $folder => $items): ?><details class="dir"><summary><?= e($folder) ?> <span class="faint num"><?= count($items) ?></span></summary><ul class="dir-list"><?php foreach ($items as [$n, $u, $flag]): if (safe_link($u)): ?><li><a href="<?= e($u) ?>" target="_blank" rel="noopener noreferrer"><?= e($n) ?></a><?php $tags = array_filter([$flag & 1 ? 'grátis' : 'com versão paga', $flag & 2 ? 'exige registo' : '', $flag & 4 ? 'para instalar' : '']); ?><span class="small faint"><?= e(implode(', ', $tags)) ?></span></li><?php endif; endforeach ?></ul></details><?php endforeach ?><div class="empty" id="dir-none" hidden>Nada encontrado no diretório.</div></div>
</section>

<section role="tabpanel" id="fora" aria-labelledby="t-fora" hidden>
    <div class="panel flush mb-3"><div class="panel-h"><h2>A plataforma já faz o mesmo</h2></div><?php foreach ($t['cobertas'] as [$n, $why]): ?><article class="find"><div><h3><?= e($n) ?></h3><div class="body"><?= e($why) ?></div></div></article><?php endforeach ?></div>
    <div class="panel flush"><div class="panel-h"><h2>Excluídas</h2></div><?php foreach ($t['excluidas'] as [$n, $why]): ?><article class="find"><div><h3><?= e($n) ?></h3><div class="body"><?= e($why) ?></div></div></article><?php endforeach ?></div>
</section>
