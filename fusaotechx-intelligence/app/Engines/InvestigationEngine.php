<?php
declare(strict_types=1);

namespace App\Engines;

use App\Core\{DB, Logger};
use App\Services\{Audit, EvidenceManager, FileStore, IndicatorParser, Settings, SourceClient, TaskScheduler};
use InvalidArgumentException;

/** Coordena todo o processo: criação, plano, execução, expansão, encerramento. */
final class InvestigationEngine
{
    public function __construct(private ?SourceClient $http = null)
    {
    }

    /**
     * @param array<int,array{type:string,value:string}> $indicators já normalizados
     * @param array<int,array{file:array,info:array}> $files já inspecionados
     */
    public function create(int $userId, array $meta, array $indicators, array $files = [], bool $isUpload = true): int
    {
        if (!$indicators && !$files) {
            throw new InvalidArgumentException('Indique pelo menos um indicador ou ficheiro.');
        }
        $pdo = DB::pdo();
        $pdo->beginTransaction();
        try {
            $first = $indicators[0]['value'] ?? $files[0]['file']['name'];
            $id = DB::insert('investigations', [
                'reference' => 'TMP' . bin2hex(random_bytes(8)), 'user_id' => $userId,
                'title' => mb_substr($meta['title'] ?: excerpt($first, 80), 0, 200),
                'objective' => $meta['objective'] ?: null, 'legal_basis' => $meta['legal_basis'] ?: null,
                'kind' => self::classify(array_merge(array_column($indicators, 'type'), array_map(static fn ($f) => $f['info']['kind'], $files))),
                'retention_until' => date('Y-m-d', time() + 86400 * max(1, (int) Settings::get('retention_days'))),
            ]);
            DB::update('investigations', ['reference' => sprintf('FTX-%s-%05d', date('Y'), $id)], $id);
            foreach ($files as $f) {
                $fileId = FileStore::store($f['file'], $f['info'], $id, $isUpload);
                EvidenceManager::fromFile($fileId, $userId);
                $this->addIndicator($id, $f['info']['kind'], mb_substr($f['file']['name'], 0, 200) . ' #' . $fileId, 'input', null, 0, $fileId);
            }
            foreach ($indicators as $i) {
                $this->addIndicator($id, $i['type'], $i['value']);
            }
            $pdo->commit();
        } catch (\Throwable $e) {
            $pdo->rollBack();
            if (isset($id)) {
                FileStore::deleteInvestigation($id);
            }
            throw $e;
        }
        return $id;
    }

    /** Regista o indicador e cria as tarefas que as regras determinam. Devolve null se já existia. */
    public function addIndicator(int $inv, string $type, string $value, string $origin = 'input', ?string $note = null, int $depth = 0, ?int $fileId = null): ?int
    {
        $id = DB::insert('indicators', [
            'investigation_id' => $inv, 'type' => $type, 'value' => $value, 'value_hash' => IndicatorParser::hash($type, $value),
            'origin' => $origin, 'origin_note' => $note, 'depth' => $depth, 'file_id' => $fileId,
        ], true);
        if (!$id) {
            return null;
        }
        if ($type !== 'text') {
            CollectContext::saveEntity($inv, $type, $value, [], $origin !== 'discovered');
            if ($origin !== 'discovered') {
                DB::q('UPDATE entities SET is_input = 1 WHERE investigation_id = ? AND entity_key = ?', [$inv, IndicatorParser::hash($type, $value)]);
            }
        }
        foreach (Rules::plan($type, $value, $depth) as $slug => $priority) {
            if ($c = CollectorRegistry::get($slug)) {
                TaskScheduler::enqueue($inv, $id, $slug, $c->module(), $priority + $depth * 100 > 250 ? 250 : $priority + $depth * 100);
            }
        }
        return $id;
    }

    public static function classify(array $types): string
    {
        $t = array_unique($types);
        $person = array_intersect($t, ['name', 'email', 'phone', 'username']);
        $infra = array_intersect($t, ['domain', 'ip', 'url']);
        return match (true) {
            count($t) === 1 => [
                'name' => 'Presença pública de pessoa', 'email' => 'Endereço de email', 'phone' => 'Número telefónico', 'username' => 'Presença digital',
                'domain' => 'Infraestrutura de domínio', 'ip' => 'Endereço de rede', 'url' => 'Página web', 'hash' => 'Amostra de ficheiro',
                'organization' => 'Organização', 'image' => 'Imagem', 'document' => 'Documento', 'text' => 'Extração de texto',
            ][reset($t)] ?? 'Geral',
            $person && $infra => 'Mista: identidade e infraestrutura',
            (bool) $person => 'Identidade digital',
            (bool) $infra => 'Infraestrutura digital',
            default => 'Geral',
        };
    }

    /** Executa uma tarefa disponível. Devolve false se não havia nenhuma. */
    public function step(?int $inv = null): bool
    {
        $task = TaskScheduler::claim($inv);
        if (!$task) {
            return false;
        }
        $id = (int) $task['investigation_id'];
        DB::q("UPDATE investigations SET status = 'processing', started_at = COALESCE(started_at, NOW()) WHERE id = ? AND status <> 'processing'", [$id]);
        foreach ((new OsintEngine($this->http))->run($task) as $d) {
            $this->expand($id, (int) $task['indicator_id'], $d);
        }
        $this->refresh($id);
        return true;
    }

    private function expand(int $inv, int $parentId, array $d): void
    {
        $depth = 1 + (int) DB::val('SELECT depth FROM indicators WHERE id = ?', [$parentId]);
        $used = (int) DB::val("SELECT COUNT(*) FROM indicators WHERE investigation_id = ? AND origin = 'discovered'", [$inv]);
        if ($depth > (int) Settings::get('max_depth') || $used >= (int) Settings::get('max_pivots') || !Rules::canPivot($d['type'], $d['value'])) {
            return;
        }
        $this->addIndicator($inv, $d['type'], $d['value'], 'discovered', mb_substr($d['note'], 0, 255), $depth);
    }

    /** Atualiza o progresso e encerra a investigação quando a fila fica vazia. */
    public function refresh(int $inv): void
    {
        $c = DB::one("SELECT COUNT(*) total, SUM(status IN ('pending','processing')) open_tasks FROM tasks WHERE investigation_id = ?", [$inv]);
        $total = (int) $c['total'];
        $open = (int) $c['open_tasks'];
        DB::update('investigations', ['progress' => $total ? min($open ? 99 : 100, (int) round(($total - $open) / $total * 100)) : 100], $inv);
        // Dois workers podem ver a fila vazia ao mesmo tempo: só encerra quem ainda a encontra em curso.
        if ($open === 0 && in_array(DB::val('SELECT status FROM investigations WHERE id = ?', [$inv]), ['pending', 'processing'], true)) {
            $this->finalize($inv);
        }
    }

    public function finalize(int $inv, bool $report = true): void
    {
        $lock = "ftxi_final_$inv";
        if (!(int) DB::val('SELECT GET_LOCK(?, 0)', [$lock])) {
            return;
        }
        try {
            (new CorrelationEngine())->run($inv);
            DB::update('investigations', ['analysis' => to_json((new AnalysisEngine())->run($inv)), 'analysed_at' => date('Y-m-d H:i:s')], $inv);
            self::settleStatus($inv);
            if ($report) {
                try {
                    (new ReportingEngine())->generate($inv, null, true);
                } catch (\Throwable $e) {
                    Logger::exception($e); // o relatório pode ser gerado manualmente; não invalida a investigação
                }
            }
            Audit::log('investigation.finished', DB::val('SELECT reference FROM investigations WHERE id = ?', [$inv]));
        } finally {
            DB::val('SELECT RELEASE_LOCK(?)', [$lock]);
        }
    }

    public static function settleStatus(int $inv): void
    {
        $c = DB::one("SELECT COUNT(*) total, SUM(status = 'failed') failed, SUM(status IN ('pending','processing')) open_tasks FROM tasks WHERE investigation_id = ?", [$inv]);
        if ((int) $c['open_tasks'] > 0) {
            return;
        }
        $alerts = (int) DB::val("SELECT COUNT(*) FROM findings WHERE investigation_id = ? AND severity = 'high' AND acknowledged_at IS NULL AND review <> 'discarded'", [$inv]);
        $status = match (true) {
            (int) $c['total'] > 0 && (int) $c['failed'] === (int) $c['total'] => 'failed',
            $alerts > 0 => 'review',
            (int) $c['failed'] > 0 => 'partial',
            default => 'completed',
        };
        DB::q('UPDATE investigations SET status = ?, completed_at = COALESCE(completed_at, NOW()), progress = 100 WHERE id = ?', [$status, $inv]);
    }

    /** Volta a colocar na fila as consultas que falharam ou não estavam configuradas. */
    public function retry(int $inv): int
    {
        $n = DB::q(
            "UPDATE tasks SET status = 'pending', attempts = 0, available_at = NOW(), finished_at = NULL
             WHERE investigation_id = ? AND (status = 'failed' OR outcome = 'API NOT CONFIGURED')", [$inv]
        )->rowCount();
        if ($n) {
            DB::q("UPDATE investigations SET status = 'pending', completed_at = NULL WHERE id = ?", [$inv]);
        }
        return $n;
    }
}
