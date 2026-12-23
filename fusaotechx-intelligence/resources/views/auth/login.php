<form method="post" action="<?= url('login') ?>" class="panel">
    <?= csrf_field() ?>
    <div class="field"><label class="form-label" for="email">Email</label><input class="form-control" id="email" name="email" type="email" autocomplete="username" required autofocus></div>
    <div class="field"><label class="form-label" for="password">Palavra-passe</label><input class="form-control" id="password" name="password" type="password" autocomplete="current-password" autocapitalize="none" autocorrect="off" spellcheck="false" required><label class="form-check mt-2"><input class="form-check-input" type="checkbox" id="show-password"> Mostrar palavra-passe</label></div>
    <button class="btn btn-main w-100">Iniciar sessão</button>
</form>
<script src="<?= asset('js/login.js') ?>" defer></script>
<p class="slogan">Investigar. Correlacionar. Compreender.</p>
