<!DOCTYPE html>
<html lang="pt" data-bs-theme="dark"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title><?= e($title) ?> · FusãoTechX Intelligence</title>
<link rel="icon" href="<?= asset('img/mark.svg') ?>" type="image/svg+xml"><link rel="stylesheet" href="<?= asset('vendor/bootstrap/bootstrap.min.css') ?>"><link rel="stylesheet" href="<?= asset('css/app.css') ?>"></head>
<body><main class="plain"><div class="plain-box <?= !empty($wide) ? 'wide' : '' ?>">
<div class="brand"><img src="<?= asset('img/mark.svg') ?>" alt=""><div><b>FUSÃOTECHX</b><span>INTELLIGENCE</span></div></div>
<?php if (session_status() === PHP_SESSION_ACTIVE): foreach (\App\Core\Session::takeFlash() as [$type, $msg]): ?><div class="notice <?= $type === 'ok' ? 'ok' : 'error' ?>" role="alert"><?= e($msg) ?></div><?php endforeach; endif ?>
<?= $content ?>
</div></main></body></html>
