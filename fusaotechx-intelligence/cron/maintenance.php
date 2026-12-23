<?php
declare(strict_types=1);

/* Cron, uma vez por dia:  15 3 * * * php /home/CONTA/fusaotechx-intelligence/cron/maintenance.php >/dev/null 2>&1 */
use App\Core\Logger;
use App\Services\Maintenance;

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}
require dirname(__DIR__) . '/app/bootstrap.php';
if (!is_file(storage_path('installed.lock'))) {
    exit("Aplicação não instalada.\n");
}
$file = Maintenance::backup();
$done = Maintenance::cleanup();
Logger::info('Manutenção diária', ['backup' => basename($file)] + $done);
echo 'Cópia: ' . basename($file) . ' · ' . to_json($done) . "\n";
