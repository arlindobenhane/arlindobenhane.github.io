<?php
/* Servidor de desenvolvimento:  php -S 127.0.0.1:8000 -t public bin/dev-router.php */
if (PHP_SAPI !== 'cli-server') {
    http_response_code(404);
    exit;
}
$path = rawurldecode(parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH) ?: '/');
$public = dirname(__DIR__) . '/public';
if ($path === '/install.php') {
    require $public . '/install.php';
    return true;
}
if ($path !== '/' && is_file($public . $path) && !str_ends_with($path, '.php') && !str_contains($path, '..')) {
    return false;
}
$_SERVER['SCRIPT_NAME'] = '/index.php';
require $public . '/index.php';
