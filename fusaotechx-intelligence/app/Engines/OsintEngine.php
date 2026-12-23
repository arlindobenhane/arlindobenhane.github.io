<?php
declare(strict_types=1);

namespace App\Engines;

use App\Core\{DB, Logger};
use App\Services\{SourceClient, SourceException};

/** Executa uma tarefa da fila: corre o coletor, traduz o desfecho e regista a consulta. */
final class OsintEngine
{
    public const MAX_ATTEMPTS = 3;

    public function __construct(private ?SourceClient $http = null)
    {
    }

    /** @return array indicadores propostos para expansão */
    public function run(array $task): array
    {
        $collector = CollectorRegistry::get($task['collector']);
        $indicator = DB::one('SELECT * FROM indicators WHERE id = ?', [$task['indicator_id']]);
        $http = $this->http ?? new SourceClient();
        $start = microtime(true);
        $discovered = [];
        $retry = false;
        if (!$collector || !$indicator) {
            [$outcome, $message] = [SourceException::UNAVAILABLE, 'Coletor inexistente nesta versão.'];
        } else {
            $ctx = new CollectContext($task, $indicator, $collector, $http);
            try {
                $collector->collect($ctx);
                $outcome = $ctx->outcome ?? ($ctx->count ? SourceException::OK : SourceException::NO_RESULTS);
                $message = $ctx->message ?: ($ctx->count ? $ctx->count . ($ctx->count === 1 ? ' resultado' : ' resultados') : '');
                $discovered = $ctx->discovered;
            } catch (SourceException $e) {
                $outcome = $e->outcome;
                $message = $e->getMessage();
                $retry = $e->retry;
            } catch (\Throwable $e) {
                $outcome = SourceException::UNAVAILABLE;
                $message = 'Resposta inesperada da fonte. Referência no registo: ' . Logger::exception($e) . '.';
            }
        }
        $failed = in_array($outcome, [SourceException::UNAVAILABLE, SourceException::LIMIT], true);
        $again = $failed && $retry && (int) $task['attempts'] < self::MAX_ATTEMPTS;

        DB::insert('source_log', [
            'investigation_id' => $task['investigation_id'], 'task_id' => $task['id'],
            'source_name' => $collector?->source() ?? $task['collector'], 'target' => excerpt($indicator['value'] ?? '', 480),
            'outcome' => $outcome, 'http_status' => $http->lastStatus ?: null, 'duration_ms' => (int) ((microtime(true) - $start) * 1000),
            'from_cache' => (int) ($http->lastStatus && $http->allCached), 'message' => mb_substr($message, 0, 500),
        ]);
        DB::q(
            'UPDATE tasks SET status = ?, outcome = ?, message = ?, locked_by = NULL, locked_at = NULL, finished_at = ?,
                available_at = DATE_ADD(NOW(), INTERVAL ? SECOND) WHERE id = ?',
            [$again ? 'pending' : ($failed ? 'failed' : 'completed'), $outcome, mb_substr($message, 0, 500), $again ? null : date('Y-m-d H:i:s'), $again ? 10 * (3 ** (int) $task['attempts']) : 0, $task['id']]
        );
        return $discovered;
    }
}
