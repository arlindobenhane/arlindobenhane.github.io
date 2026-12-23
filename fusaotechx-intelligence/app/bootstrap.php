<?php
declare(strict_types=1);

use App\Core\Config;

if (!is_file(dirname(__DIR__) . '/vendor/autoload.php')) {
    http_response_code(500);
    exit('Dependências em falta: execute "composer install --no-dev" ou use o pacote ZIP, que já as inclui.');
}
require dirname(__DIR__) . '/vendor/autoload.php';

Config::loadEnv(base_path('.env'));
date_default_timezone_set((string) config('app.timezone'));
mb_internal_encoding('UTF-8');
error_reporting(E_ALL);
ini_set('display_errors', '0');
ini_set('log_errors', '1');
ini_set('error_log', storage_path('logs/php.log'));
