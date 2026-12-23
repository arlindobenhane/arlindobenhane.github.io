<?php
declare(strict_types=1);

namespace App\Services;

use App\Core\DB;

/** Fila em MySQL. A reserva é um único UPDATE atómico: vários workers podem correr ao mesmo tempo. */
final class TaskScheduler
{
    public static function enqueue(int $inv, int $indicatorId, string $collector, string $module, int $priority): bool
    {
        return DB::insert('tasks', [
            'investigation_id' => $inv, 'indicator_id' => $indicatorId, 'collector' => $collector, 'module' => $module, 'priority' => $priority,
            'available_at' => date('Y-m-d H:i:s'),
        ], true) > 0;
    }

    public static function claim(?int $inv = null): ?array
    {
        $token = bin2hex(random_bytes(16));
        $n = DB::q(
            "UPDATE tasks SET status = 'processing', locked_by = ?, locked_at = NOW(), attempts = attempts + 1, started_at = COALESCE(started_at, NOW())
             WHERE status = 'pending' AND available_at <= NOW()" . ($inv ? ' AND investigation_id = ?' : '') . '
             ORDER BY priority, id LIMIT 1',
            $inv ? [$token, $inv] : [$token]
        )->rowCount();
        return $n ? DB::one('SELECT * FROM tasks WHERE locked_by = ?', [$token]) : null;
    }

    /** Recupera tarefas interrompidas (tempo esgotado, processo terminado pelo alojamento). */
    public static function releaseStale(): int
    {
        DB::q("UPDATE tasks SET status = 'failed', outcome = 'SOURCE UNAVAILABLE', message = 'Interrompida repetidamente pelo servidor.', locked_by = NULL, finished_at = NOW()
               WHERE status = 'processing' AND locked_at < DATE_SUB(NOW(), INTERVAL 5 MINUTE) AND attempts >= 3");
        return DB::q("UPDATE tasks SET status = 'pending', locked_by = NULL, locked_at = NULL
               WHERE status = 'processing' AND locked_at < DATE_SUB(NOW(), INTERVAL 5 MINUTE)")->rowCount();
    }
}
