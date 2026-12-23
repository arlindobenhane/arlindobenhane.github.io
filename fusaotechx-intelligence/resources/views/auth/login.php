<form method="post" action="<?= url('login') ?>" class="panel">
    <?= csrf_field() ?>
    <div class="field"><label class="form-label" for="email">Email</label><input class="form-control" id="email" name="email" type="email" autocomplete="username" required autofocus></div>
    <div class="field"><label class="form-label" for="password">Palavra-passe</label><input class="form-control" id="password" name="password" type="password" autocomplete="current-password" required></div>
    <button class="btn btn-main w-100">Iniciar sessão</button>
</form>
<p class="slogan">Investigar. Correlacionar. Compreender.</p>
