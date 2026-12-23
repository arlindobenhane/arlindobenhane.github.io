<?php
$v = static fn (string $k, string $d = '') => e(is_string($_POST[$k] ?? null) ? $_POST[$k] : $d);
$scheme = \App\Core\Request::isSecure() ? 'https://' : 'http://';
$host = preg_replace('/[^A-Za-z0-9.:\[\]-]/', '', $_SERVER['HTTP_HOST'] ?? '');
$f = static function (string $k, string $l, string $val = '', string $type = 'text', string $hint = '', string $attr = 'required') { ?>
    <div class="field"><label class="form-label" for="<?= $k ?>"><?= e($l) ?></label><input class="form-control" id="<?= $k ?>" name="<?= $k ?>" type="<?= $type ?>" value="<?= $val ?>" <?= $attr ?>><?php if ($hint): ?><p class="hint"><?= e($hint) ?></p><?php endif ?></div>
<?php }; ?>
<h1><?= ['', 'Instalação', 'Base de dados', 'Aplicação', 'Conta de administrador', 'Primeiras APIs'][$step] ?></h1>
<p class="muted mt-1 mb-3">Passo <?= $step ?> de <?= count($steps) ?></p>
<?php foreach ($errors as $x): ?><div class="notice error" role="alert"><?= e($x) ?></div><?php endforeach ?>
<form class="panel" method="post" action="<?= url('install.php?step=' . $step) ?>"><?= csrf_field() ?><input type="hidden" name="step" value="<?= $step ?>">
<?php if ($step === 1): ?>
    <table class="tbl mb-4"><tbody><?php foreach ($checks as [$l, $n, $ok, $must]): ?><tr><td><?= e($l) ?><?php if ($n): ?> <span class="small muted"><?= e($n) ?></span><?php endif ?></td><td class="text-end"><span class="tag <?= $ok ? 'completed' : ($must ? 'failed' : 'partial') ?>"><?= $ok ? 'OK' : ($must ? 'Em falta' : 'Opcional, em falta') ?></span></td></tr><?php endforeach ?></tbody></table>
    <?php $f('code', 'Código de instalação', '', 'text', 'Abra storage/setup-code.txt no Gestor de Ficheiros do cPanel e copie o código. Confirma que tem acesso ao alojamento.', 'required autocomplete="off"') ?>
<?php elseif ($step === 2): ?>
    <p class="muted mb-3">Crie a base e o utilizador em MySQL Databases, no cPanel, e dê ao utilizador todos os privilégios sobre essa base. As tabelas são criadas agora.</p>
    <div class="row"><div class="col-sm-8"><?php $f('host', 'Servidor', $v('host', 'localhost')) ?></div><div class="col-sm-4"><?php $f('port', 'Porta', $v('port', '3306'), 'number') ?></div></div>
    <?php $f('name', 'Nome da base de dados', $v('name', $saved['db']['name'] ?? '')); $f('user', 'Utilizador', $v('user', $saved['db']['user'] ?? '')); $f('pass', 'Palavra-passe', '', 'password', '', 'autocomplete="off"') ?>
<?php elseif ($step === 3): ?>
    <?php $f('org', 'Organização', $v('org', 'FusãoTechX Mz'), 'text', 'Aparece na capa dos relatórios.'); $f('url', 'Endereço da plataforma', $v('url', $scheme . $host . base_url()), 'url') ?>
    <div class="row"><div class="col-sm-7"><div class="field"><label class="form-label" for="timezone">Fuso horário</label><select class="form-select" id="timezone" name="timezone"><?php foreach (DateTimeZone::listIdentifiers() as $z): ?><option<?= $z === ($_POST['timezone'] ?? 'Africa/Maputo') ? ' selected' : '' ?>><?= $z ?></option><?php endforeach ?></select></div></div><div class="col-sm-5"><?php $f('region', 'País predefinido', $v('region', 'MZ'), 'text', 'Para telefones sem indicativo.', 'required maxlength="2"') ?></div></div>
<?php elseif ($step === 4): ?>
    <?php $f('name', 'Nome', $v('name')); $f('email', 'Email', $v('email'), 'email', '', 'required autocomplete="username"'); $f('password', 'Palavra-passe', '', 'password', 'Pelo menos 12 caracteres.', 'required autocomplete="new-password"'); $f('repeat', 'Repetir palavra-passe', '', 'password', '', 'required autocomplete="new-password"') ?>
<?php else: ?>
    <p class="muted mb-4">Tudo opcional. Sem chaves, a plataforma usa apenas as fontes públicas que não as exigem. Estas e outras APIs podem ser configuradas depois em Integrations.</p>
    <?php foreach (['searxng', 'brave', 'virustotal', 'abuseipdb'] as $slug): $d = config("integrations.$slug"); foreach ($d['fields'] as $k => $fd): ?><div class="field"><label class="form-label" for="<?= "$slug-$k" ?>"><?= e($d['name'] . ': ' . $fd['label']) ?></label><input class="form-control" id="<?= "$slug-$k" ?>" name="cred[<?= $slug ?>][<?= $k ?>]" type="<?= $fd['type'] === 'secret' ? 'password' : ($fd['type'] === 'url' ? 'url' : 'text') ?>" autocomplete="off"><p class="hint"><a href="<?= e($d['signup']) ?>" target="_blank" rel="noopener noreferrer">Obter acesso</a></p></div><?php endforeach; endforeach ?>
<?php endif ?>
    <div class="d-flex gap-2"><button class="btn btn-main"<?= $step === 1 && !$ready ? ' disabled' : '' ?>><?= [1 => 'Continuar', 'Ligar e criar tabelas', 'Guardar configuração', 'Criar administrador', 'Concluir instalação'][$step] ?></button><?php if ($step > 1): ?><a class="btn btn-ghost" href="?step=<?= $step - 1 ?>">Voltar</a><?php endif ?></div>
</form>
