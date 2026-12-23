<?php
use App\Core\{Auth, Session};
$u = Auth::user();
$nav = $nav ?? '';
$w = Auth::canWrite();
$adm = Auth::isAdmin();
$menu = [
    [['overview', '', 'Visão geral', 'bi-grid-1x2', true], ['new', 'investigations/new', 'Nova investigação', 'bi-plus-lg', $w], ['investigations', 'investigations', 'As minhas investigações', 'bi-folder2-open', true], ['search', 'search', 'Pesquisa OSINT', 'bi-search', $w]],
    [['image', 'module/image', 'Análise de imagens', 'bi-image', $w], ['email', 'module/email', 'Análise de emails', 'bi-envelope', $w], ['phone', 'module/phone', 'Análise de telefones', 'bi-telephone', $w], ['domain', 'module/domain', 'Análise de domínios', 'bi-globe2', $w], ['ip', 'module/ip', 'Análise de IPs', 'bi-hdd-network', $w], ['social', 'module/social', 'Análise de redes sociais', 'bi-people', $w], ['threat', 'module/threat', 'Análise de ameaças', 'bi-shield-exclamation', $w]],
    [['evidence', 'evidence', 'Evidências digitais', 'bi-archive', true], ['graph', 'graph', 'Grafo de relações', 'bi-share', true], ['assistant', 'assistant', 'Assistente de análise', 'bi-list-check', true], ['reports', 'reports', 'Relatórios', 'bi-file-earmark-pdf', true]],
    [['tools', 'tools', 'Ferramentas', 'bi-tools', true], ['integrations', 'integrations', 'Integrações', 'bi-plug', $adm], ['settings', 'settings', 'Definições', 'bi-gear', true], ['audit', 'audit', 'Registo de auditoria', 'bi-journal-text', $adm]],
];
?>
<!DOCTYPE html>
<html lang="pt" data-bs-theme="dark">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title><?= e($title) ?> · FusãoTechX Intelligence</title>
<meta name="csrf" content="<?= e(\App\Core\Csrf::token()) ?>"><meta name="base" content="<?= e(base_url()) ?>"><meta name="theme-color" content="#0b0c15">
<link rel="icon" href="<?= asset('img/mark.svg') ?>" type="image/svg+xml">
<link rel="stylesheet" href="<?= asset('vendor/bootstrap/bootstrap.min.css') ?>"><link rel="stylesheet" href="<?= asset('vendor/icons/bootstrap-icons.min.css') ?>"><link rel="stylesheet" href="<?= asset('css/app.css') ?>">
</head>
<body>
<a class="visually-hidden-focusable" href="#conteudo">Saltar para o conteúdo</a>
<div class="shell">
<aside class="side" id="side">
    <a class="brand" href="<?= url() ?>"><img src="<?= asset('img/mark.svg') ?>" alt=""><div><b>FUSÃOTECHX</b><span>INTELLIGENCE</span></div></a>
    <nav aria-label="Principal">
    <?php foreach ($menu as $group): $group = array_filter($group, static fn ($m) => $m[4]); if (!$group) { continue; } ?>
        <ul class="nav-list"><?php foreach ($group as [$key, $path, $label, $icon]): ?><li><a href="<?= url($path) ?>"<?= $nav === $key ? ' aria-current="page"' : '' ?>><i class="bi <?= $icon ?>" aria-hidden="true"></i><?= e($label) ?></a></li><?php endforeach ?></ul>
    <?php endforeach ?>
    </nav>
    <div class="who"><div><b><?= e($u['name']) ?></b><span class="muted"><?= ['admin' => 'Administrador', 'investigator' => 'Investigador', 'viewer' => 'Leitura'][$u['role']] ?></span></div>
        <form method="post" action="<?= url('logout') ?>"><?= csrf_field() ?><button class="btn btn-ghost btn-icon" title="Terminar sessão" aria-label="Terminar sessão"><i class="bi bi-box-arrow-right"></i></button></form></div>
</aside>
<div>
    <header class="top">
        <button class="btn btn-ghost btn-icon menu-btn" id="menu" aria-controls="side" aria-expanded="false" aria-label="Abrir menu"><i class="bi bi-list"></i></button>
        <form action="<?= url('investigations') ?>" role="search"><i class="bi bi-search" aria-hidden="true"></i><input class="form-control" type="search" name="q" value="<?= $nav === 'investigations' ? e($q ?? '') : '' ?>" placeholder="Procurar nas investigações" aria-label="Procurar nas investigações"></form>
        <?php if ($w && $nav !== 'new'): ?><a class="btn btn-main ms-auto text-nowrap" href="<?= url('investigations/new') ?>"><i class="bi bi-plus-lg"></i><span class="d-none d-sm-inline"> Nova investigação</span></a><?php endif ?>
    </header>
    <main class="main <?= !empty($wide) ? 'wide' : '' ?>" id="conteudo">
        <?php foreach (Session::takeFlash() as [$type, $msg]): ?><div class="notice <?= $type === 'ok' ? 'ok' : 'error' ?>" role="<?= $type === 'ok' ? 'status' : 'alert' ?>"><?= e($msg) ?></div><?php endforeach ?>
        <?= $content ?>
    </main>
</div>
</div>
<script src="<?= asset('vendor/bootstrap/bootstrap.bundle.min.js') ?>" defer></script>
<script src="<?= asset('js/app.js') ?>" defer></script>
<?php foreach ($scripts ?? [] as $s): ?><script src="<?= asset($s) ?>" defer></script><?php endforeach ?>
</body></html>
