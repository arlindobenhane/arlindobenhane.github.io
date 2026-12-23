<?php
declare(strict_types=1);

/* Usa uma base separada, apagada a cada execução. O nome tem de terminar em _test.
   FTX_TEST_DB="host;nome_test;utilizador;palavra-passe" vendor/bin/phpunit */
use App\Core\{Config, DB};

require dirname(__DIR__) . '/vendor/autoload.php';
[$host, $name, $user, $pass] = explode(';', getenv('FTX_TEST_DB') ?: 'localhost;ftx_test;root;', 4) + ['', '', '', ''];
if (!str_ends_with($name, '_test')) {
    exit("O nome da base de testes tem de terminar em _test.\n");
}
$env = tempnam(sys_get_temp_dir(), 'ftx');
// OUTBOUND_PROXY fictício: garante que nenhum teste resolve nomes nem abre ligações.
file_put_contents($env, 'APP_KEY=' . base64_encode(str_repeat('k', 32)) . "\nAPP_URL=https://teste.example\nOUTBOUND_PROXY=http://127.0.0.1:9\nDB_HOST=$host\nDB_PORT=3306\nDB_NAME=$name\nDB_USER=$user\nDB_PASS=$pass\n");
Config::loadEnv($env);
unlink($env);
date_default_timezone_set('Africa/Maputo');
$pdo = DB::connect(['host' => $host, 'port' => 3306, 'name' => $name, 'user' => $user, 'pass' => $pass]);
$pdo->exec('SET FOREIGN_KEY_CHECKS = 0');
foreach ($pdo->query('SHOW TABLES')->fetchAll(PDO::FETCH_COLUMN) as $t) {
    $pdo->exec("DROP TABLE `$t`");
}
foreach (array_filter(array_map('trim', preg_split('/;\s*(?:\n|$)/', preg_replace('/^\s*--.*$/m', '', file_get_contents(base_path('database/database.sql')))))) as $q) {
    $pdo->exec($q);
}
DB::use($pdo);
$_SESSION = [];
