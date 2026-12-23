<?php
declare(strict_types=1);

/* Processa a fila durante um tempo limitado. Devolve o número de tarefas executadas. */
use App\Core\DB;
use App\Engines\InvestigationEngine;
use App\Services\{Settings, TaskScheduler};

return static function (int $seconds): int {
    Settings::set('cron_last_run', date('Y-m-d H:i:s'));
    TaskScheduler::releaseStale();
    $engine = new InvestigationEngine();
    $end = time() + $seconds;
    $n = 0;
    while (time() < $end && $engine->step()) {
        $n++;
    }
    // Investigações cuja última tarefa terminou sem que o encerramento chegasse a correr.
    foreach (DB::all("SELECT i.id FROM investigations i WHERE i.status IN ('pending','processing') AND NOT EXISTS (SELECT 1 FROM tasks t WHERE t.investigation_id = i.id AND t.status IN ('pending','processing')) LIMIT 5") as $i) {
        $engine->refresh((int) $i['id']);
    }
    return $n;
};
