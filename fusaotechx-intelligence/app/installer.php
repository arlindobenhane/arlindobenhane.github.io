<?php
declare(strict_types=1);

use App\Core\{Auth, Config, Csrf, DB, HttpException, Logger, Request, Response, Session, View};
use App\Services\{Audit, IntegrationManager, Settings};

/* Assistente de instalação. Só corre enquanto storage/installed.lock não existir. */

Response::securityHeaders();
if (is_file(storage_path('installed.lock'))) {
    http_response_code(404);
    echo View::page('error', ['title' => 'Instalador bloqueado', 'status' => 404, 'message' => 'A plataforma já está instalada e o instalador foi bloqueado.'], 'plain');
    exit;
}

$dirs = ['storage/logs', 'storage/reports', 'storage/evidence', 'storage/cache', 'storage/sessions', 'storage/backups'];
foreach ($dirs as $d) {
    if (!is_dir(base_path($d))) {
        @mkdir(base_path($d), 0750, true);
    }
}
Session::start();

// Código que prova acesso aos ficheiros: impede que um visitante instale antes do proprietário.
$codeFile = storage_path('setup-code.txt');
if (!is_file($codeFile) && is_writable(storage_path())) {
    file_put_contents($codeFile, strtoupper(bin2hex(random_bytes(5))), LOCK_EX);
    chmod($codeFile, 0640);
}

$checks = [
    ['PHP 8.2 ou superior', PHP_VERSION, true, true],
    ['Pasta storage com escrita', '', is_writable(storage_path()), true],
    ['Pasta da aplicação com escrita (para criar .env)', '', is_file(base_path('.env')) ? is_writable(base_path('.env')) : is_writable(base_path()), true],
];
foreach (['json' => true, 'fileinfo' => true, 'gd' => true, 'zip' => true, 'xml' => true, 'iconv' => true, 'zlib' => true, 'exif' => false, 'intl' => false] as $x => $must) {
    $checks[] = ["Extensão $x", $must ? '' : 'Recomendada', extension_loaded($x), $must];
}
$checks[] = ['WebP em GD', 'Recomendado', function_exists('imagecreatefromwebp'), false];
$checks[] = ['HTTPS ativo', 'Recomendado. Ative o AutoSSL antes de usar', Request::isSecure(), false];
$ready = !array_filter($checks, static fn ($c) => $c[3] && !$c[2]);

$s = &$_SESSION['_install'];
$s ??= ['step' => 1];
$steps = [1 => 'Requisitos', 'Base de dados', 'Aplicação', 'Administrador', 'APIs'];
$errors = [];

$writeEnv = static function (array $v): void {
    $out = "# Gerado pelo instalador em " . date('Y-m-d H:i') . ". Não publicar.\n";
    foreach ($v as $k => $x) {
        if (preg_match('/[\r\n\0]/', (string) $x)) {
            throw new RuntimeException("Valor inválido em $k.");
        }
        $out .= $k . '="' . addcslashes((string) $x, "\\\"") . "\"\n";
    }
    $tmp = base_path('.env.tmp');
    if (file_put_contents($tmp, $out, LOCK_EX) === false || !chmod($tmp, 0600) || !rename($tmp, base_path('.env'))) {
        throw new RuntimeException('Não foi possível gravar o ficheiro .env. Verifique as permissões da pasta.');
    }
};

if (Request::method() === 'POST') {
    try {
        Csrf::check();
        $step = Request::int('step');
        if ($step > $s['step']) {
            throw new HttpException(400, 'Complete primeiro os passos anteriores.');
        }
        if ($step === 1) {
            $s['tries'] = ($s['tries'] ?? 0) + 1;
            if (!$ready) {
                $errors[] = 'Corrija os requisitos obrigatórios antes de continuar.';
            } elseif (!hash_equals(trim((string) file_get_contents($codeFile)), strtoupper(Request::str('code')))) {
                usleep(700000);
                $errors[] = 'O código não corresponde ao conteúdo de storage/setup-code.txt.';
            } else {
                session_regenerate_id(true);
                $s['step'] = 2;
            }
        } elseif ($step === 2) {
            $cfg = ['host' => Request::str('host', 'localhost'), 'port' => (string) Request::int('port', 3306), 'name' => Request::str('name'), 'user' => Request::str('user'), 'pass' => is_string($_POST['pass'] ?? null) ? $_POST['pass'] : ''];
            if (!preg_match('/^[A-Za-z0-9._:-]+$/', $cfg['host']) || !preg_match('/^[A-Za-z0-9_$-]+$/', $cfg['name'])) {
                $errors[] = 'O servidor ou o nome da base de dados tem caracteres inválidos.';
            } else {
                try {
                    $pdo = DB::connect($cfg);
                    $v = (string) $pdo->query('SELECT VERSION()')->fetchColumn();
                    $maria = stripos($v, 'maria') !== false;
                    if (version_compare(preg_replace('/^5\.5\.5-/', '', $v), $maria ? '10.4' : '8.0', '<')) {
                        $errors[] = "Versão $v não suportada. É necessário MySQL 8.0 ou MariaDB 10.4.";
                    } else {
                        $sql = preg_replace('/^\s*--.*$/m', '', (string) file_get_contents(base_path('database/database.sql')));
                        foreach (array_filter(array_map('trim', preg_split('/;\s*(?:\n|$)/', $sql))) as $q) {
                            $pdo->exec($q);
                        }
                        $s['db'] = $cfg;
                        $s['step'] = max($s['step'], 3);
                    }
                } catch (PDOException $x) {
                    Logger::exception($x);
                    $errors[] = match ((int) ($x->errorInfo[1] ?? $x->getCode())) {
                        1045, 1044 => 'Utilizador ou palavra-passe recusados, ou utilizador sem permissões nesta base de dados.',
                        1049 => 'A base de dados indicada não existe. Crie-a primeiro no cPanel.',
                        2002, 2005 => 'Não foi possível contactar o servidor MySQL.',
                        default => 'A base de dados devolveu um erro: ' . $x->getMessage(),
                    };
                }
            }
        } elseif ($step === 3) {
            $u = rtrim(Request::str('url'), '/');
            $tz = Request::str('timezone');
            $region = strtoupper(Request::str('region'));
            if (!filter_var($u, FILTER_VALIDATE_URL) || !safe_link($u)) {
                $errors[] = 'Indique o endereço completo, com https://.';
            } elseif (!in_array($tz, DateTimeZone::listIdentifiers(), true)) {
                $errors[] = 'Fuso horário inválido.';
            } elseif (!preg_match('/^[A-Z]{2}$/', $region)) {
                $errors[] = 'O país deve ter duas letras, por exemplo MZ.';
            } else {
                $key = (string) Config::env('APP_KEY', '');
                $writeEnv([
                    'APP_URL' => $u, 'APP_KEY' => strlen((string) base64_decode($key, true)) === 32 ? $key : base64_encode(random_bytes(32)),
                    'APP_TIMEZONE' => $tz, 'SESSION_IDLE_MINUTES' => '60', 'DB_HOST' => $s['db']['host'], 'DB_PORT' => $s['db']['port'],
                    'DB_NAME' => $s['db']['name'], 'DB_USER' => $s['db']['user'], 'DB_PASS' => $s['db']['pass'],
                ] + (Config::env('OUTBOUND_PROXY') ? ['OUTBOUND_PROXY' => Config::env('OUTBOUND_PROXY')] : []));
                DB::use(DB::connect($s['db']));
                Settings::set('org_name', Request::str('org', 'FusãoTechX Mz', 120) ?: 'FusãoTechX Mz');
                Settings::set('default_region', $region);
                $s['step'] = max($s['step'], 4);
            }
        } elseif ($step === 4) {
            $email = mb_strtolower(Request::str('email', '', 190));
            $pass = is_string($_POST['password'] ?? null) ? $_POST['password'] : '';
            if (Request::str('name') === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
                $errors[] = 'Indique o nome e um email válido.';
            } elseif ($err = Auth::passwordError($pass)) {
                $errors[] = $err;
            } elseif ($pass !== ($_POST['repeat'] ?? '')) {
                $errors[] = 'As palavras-passe não coincidem.';
            } else {
                DB::q('INSERT INTO users (name, email, password_hash, role) VALUES (?, ?, ?, "admin") ON DUPLICATE KEY UPDATE name = VALUES(name), password_hash = VALUES(password_hash), role = "admin", is_active = 1, session_version = session_version + 1', [Request::str('name', '', 120), $email, Auth::hash($pass)]);
                $s['step'] = max($s['step'], 5);
            }
        } elseif ($step === 5) {
            foreach (Request::arr('cred') as $slug => $values) {
                if (config("integrations.$slug") && is_array($values) && array_filter($values)) {
                    IntegrationManager::save((string) $slug, $values, true, config("integrations.$slug.daily_limit"));
                }
            }
            Audit::log('install.completed', 'versão ' . config('app.version'));
            if (file_put_contents(storage_path('installed.lock'), date('c'), LOCK_EX) === false) {
                throw new RuntimeException('Não foi possível bloquear o instalador: a pasta storage não aceita escrita.');
            }
            @unlink($codeFile);
            $_SESSION = [];
            session_regenerate_id(true);
            Session::flash('ok', 'Instalação concluída e instalador bloqueado. Inicie sessão com a conta de administrador.');
            header('Location: ' . url('login'));
            exit;
        }
    } catch (HttpException | RuntimeException $x) {
        $errors[] = $x instanceof PDOException ? 'Erro de base de dados. Consulte storage/logs. Referência: ' . Logger::exception($x) : $x->getMessage();
    }
    if (!$errors) {
        header('Location: ' . url('install.php'));
        exit;
    }
}

$show = min($s['step'], max(1, (int) ($_GET['step'] ?? $s['step'])));
echo View::page('install', ['title' => 'Instalação', 'wide' => true, 'steps' => $steps, 'step' => $show, 'reached' => $s['step'], 'errors' => $errors, 'checks' => $checks, 'ready' => $ready, 'saved' => $s], 'plain');
