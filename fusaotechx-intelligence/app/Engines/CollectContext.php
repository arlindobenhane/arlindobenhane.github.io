<?php
declare(strict_types=1);

namespace App\Engines;

use App\Core\DB;
use App\Services\{Dns, EvidenceManager, IndicatorParser, SourceClient, SourceException};

/** Interface entre um coletor e o resto do sistema: ler o indicador, consultar, registar resultados. */
final class CollectContext
{
    public readonly string $type;
    public readonly string $value;
    public readonly int $investigationId;
    public readonly Dns $dns;
    public int $count = 0;
    public ?string $outcome = null;
    public string $message = '';
    /** @var array<int,array{type:string,value:string,note:string}> */
    public array $discovered = [];
    private string $queriedAt;

    public function __construct(public readonly array $task, public readonly array $indicator, private Collector $collector, public readonly SourceClient $http)
    {
        $this->type = $indicator['type'];
        $this->value = $indicator['value'];
        $this->investigationId = (int) $indicator['investigation_id'];
        $this->dns = new Dns($http);
        $this->queriedAt = date('Y-m-d H:i:s');
    }

    public function file(): array
    {
        $f = DB::one('SELECT * FROM files WHERE id = ?', [$this->indicator['file_id']]);
        if (!$f || !is_file(storage_path($f['stored_path']))) {
            throw new SourceException(SourceException::UNAVAILABLE, 'O ficheiro já não está disponível no servidor.');
        }
        return $f + ['path' => storage_path($f['stored_path'])];
    }

    /**
     * key junta num só resultado o que vários coletores encontram sob o mesmo título.
     * Campos: title (obrigatório), category, description, data, url, image, assertion, match, severity, source.
     */
    public function finding(array $f): int
    {
        $row = [
            'investigation_id' => $this->investigationId,
            'task_id' => $this->task['id'], 'indicator_id' => $this->indicator['id'],
            'module' => $this->collector->module(),
            'category' => $f['category'] ?? 'resultado',
            'title' => mb_substr(utf8($f['title']), 0, 255),
            'description' => isset($f['description']) ? mb_substr(utf8((string) $f['description']), 0, 8000) : null,
            'data' => isset($f['data']) ? to_json(array_filter($f['data'], static fn ($v) => $v !== null && $v !== '' && $v !== [])) : null,
            'source_name' => $f['source'] ?? $this->collector->source(),
            'source_url' => safe_link($f['url'] ?? null),
            'image_url' => safe_link($f['image'] ?? null),
            'assertion' => $f['assertion'] ?? 'unverified',
            'match_level' => $f['match'] ?? null,
            'severity' => $f['severity'] ?? 'none',
            'queried_at' => $this->queriedAt,
        ];
        $row['fingerprint'] = hash('sha256', implode('|', [$f['key'] ?? $this->collector->slug(), $this->indicator['id'], $row['category'], $row['source_url'] ?? '', $row['title']]));
        $this->count++;
        $id = DB::insert('findings', $row, true);
        if (!$id) { // repetição da tarefa: atualiza em vez de duplicar
            $id = (int) DB::val('SELECT id FROM findings WHERE investigation_id = ? AND fingerprint = ?', [$this->investigationId, $row['fingerprint']]);
            DB::update('findings', ['description' => $row['description'], 'data' => $row['data'], 'queried_at' => $row['queried_at'], 'severity' => $row['severity']], $id);
        }
        if ($row['assertion'] === 'fact' || $row['severity'] !== 'none') {
            EvidenceManager::fromFinding(['id' => $id] + $row);
        }
        return $id;
    }

    public function entity(string $type, string $label, array $data = [], bool $input = false): int
    {
        return self::saveEntity($this->investigationId, $type, $label, $data, $input);
    }

    public static function saveEntity(int $inv, string $type, string $label, array $data = [], bool $input = false): int
    {
        $label = mb_substr(utf8($label), 0, 500);
        $key = IndicatorParser::hash($type, $label);
        $row = DB::one('SELECT id, data FROM entities WHERE investigation_id = ? AND entity_key = ?', [$inv, $key]);
        if ($row) {
            if ($data) {
                DB::update('entities', ['data' => to_json($data + (json_decode((string) $row['data'], true) ?: []))], $row['id']);
            }
            return (int) $row['id'];
        }
        return DB::insert('entities', ['investigation_id' => $inv, 'type' => $type, 'label' => $label, 'entity_key' => $key, 'data' => $data ? to_json($data) : null, 'is_input' => (int) $input], true)
            ?: (int) DB::val('SELECT id FROM entities WHERE investigation_id = ? AND entity_key = ?', [$inv, $key]);
    }

    /** Entidade do próprio indicador em análise. */
    public function self(array $data = []): int
    {
        return $this->entity($this->type, $this->value, $data);
    }

    /** Ligação documentada. A explicação é obrigatória e é mostrada no grafo e no relatório. */
    public function relate(int $from, int $to, string $type, string $explanation, ?string $url = null, string $assertion = 'fact', ?string $source = null): void
    {
        if ($from === $to || !$from || !$to) {
            return;
        }
        DB::insert('relations', [
            'investigation_id' => $this->investigationId, 'from_id' => $from, 'to_id' => $to, 'type' => $type,
            'explanation' => mb_substr($explanation, 0, 500), 'source_name' => $source ?? $this->collector->source(), 'source_url' => safe_link($url), 'assertion' => $assertion,
        ], true);
    }

    /** Propõe um indicador técnico para expansão. As regras decidem se é aceite. */
    public function discover(string $type, string $value, string $note): void
    {
        $this->discovered[] = ['type' => $type, 'value' => $value, 'note' => $note];
    }

    public function none(string $message = ''): void
    {
        $this->outcome = SourceException::NO_RESULTS;
        $this->message = $message;
    }
}
