<?php
declare(strict_types=1);

/* Cron, a cada minuto:  * * * * * php /home/CONTA/fusaotechx-intelligence/cron/worker.php >/dev/null 2>&1 */
if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}
require dirname(__DIR__) . '/app/bootstrap.php';
if (!is_file(storage_path('installed.lock'))) {
    exit("Aplicação não instalada.\n");
}
@set_time_limit(180);
$n = (require base_path('tasks/process_queue.php'))((int) ($argv[1] ?? 50));
echo date('c') . " $n tarefas executadas\n";
