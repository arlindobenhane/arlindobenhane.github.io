<?php
declare(strict_types=1);

namespace App\Engines;

use App\Core\DB;
use App\Services\{ImageAnalyzer, IndicatorParser};

/**
 * Cruza os resultados. Só cria ligações com base técnica explícita; semelhanças de nome ficam para a análise, como hipóteses.
 */
final class CorrelationEngine
{
    private array $ents = [];
    private array $rels = [];

    public function run(int $inv): void
    {
        $this->structural($inv);
        $this->sharedTracking($inv);
        $this->similarImages($inv);
    }

    private function load(int $inv): void
    {
        $this->ents = [];
        foreach (DB::all('SELECT * FROM entities WHERE investigation_id = ?', [$inv]) as $e) {
            $this->ents[(int) $e['id']] = $e;
        }
        $this->rels = DB::all('SELECT * FROM relations WHERE investigation_id = ?', [$inv]);
    }

    private static function relate(int $inv, int $from, int $to, string $type, string $why, string $assertion = 'fact'): void
    {
        if ($from !== $to) {
            DB::insert('relations', ['investigation_id' => $inv, 'from_id' => $from, 'to_id' => $to, 'type' => $type, 'explanation' => $why, 'source_name' => 'Motor de correlação', 'assertion' => $assertion], true);
        }
    }

    /** Relações que decorrem da própria estrutura dos indicadores: URL→domínio, email→domínio, subdomínio, mesmo endereço. */
    private function structural(int $inv): void
    {
        $this->load($inv);
        $domains = $addresses = [];
        $connected = [];
        foreach ($this->rels as $r) {
            $connected[$r['from_id'] . '-' . $r['to_id']] = $connected[$r['to_id'] . '-' . $r['from_id']] = true;
        }
        foreach ($this->ents as $id => $e) {
            if ($e['type'] === 'domain') {
                $domains[$e['label']] = $id;
            }
        }
        foreach ($this->ents as $id => $e) {
            $target = null;
            if (in_array($e['type'], ['url', 'profile'], true)) {
                $host = strtolower((string) parse_url($e['label'], PHP_URL_HOST));
                $target = $domains[$host] ?? $domains[preg_replace('/^www\./', '', $host)] ?? null;
                $why = "O endereço pertence ao domínio $host.";
                $key = preg_replace('/^www\./', '', $host) . rtrim((string) parse_url($e['label'], PHP_URL_PATH), '/');
                if (isset($addresses[$key]) && !isset($connected["$id-{$addresses[$key]}"])) {
                    self::relate($inv, $addresses[$key], $id, 'mesmo endereço', 'As duas referências apontam para a mesma página.');
                }
                $addresses[$key] ??= $id;
            } elseif ($e['type'] === 'email') {
                $host = substr((string) strrchr($e['label'], '@'), 1);
                $target = $domains[$host] ?? null;
                $why = "O endereço usa o domínio $host.";
            } elseif ($e['type'] === 'domain') {
                $root = IndicatorParser::registrable($e['label']);
                $target = $root !== $e['label'] ? ($domains[$root] ?? null) : null;
                $why = "{$e['label']} é subdomínio de $root.";
            }
            if ($target && !isset($connected["$id-$target"])) {
                self::relate($inv, $id, $target, $e['type'] === 'domain' ? 'subdomínio' : 'pertence ao domínio', $why);
            }
        }
    }

    /** Imagens do mesmo caso com padrão visual próximo. Compara ficheiros, nunca rostos. */
    private function similarImages(int $inv): void
    {
        $rows = DB::all("SELECT e.id, f.sha256, f.dhash, f.phash FROM files f JOIN indicators i ON i.file_id = f.id JOIN entities e ON e.investigation_id = i.investigation_id AND e.type = 'image' AND e.label = i.value WHERE f.investigation_id = ? AND f.dhash IS NOT NULL ORDER BY f.id LIMIT 60", [$inv]);
        foreach ($rows as $n => $a) {
            foreach (array_slice($rows, $n + 1) as $b) {
                $d = ImageAnalyzer::distance($a['dhash'], $b['dhash']);
                $p = ImageAnalyzer::distance($a['phash'], $b['phash']);
                if ($d <= 10 && $p <= 12) {
                    self::relate($inv, (int) $a['id'], (int) $b['id'], 'imagem semelhante', "Hashes visuais próximos (dHash a $d bits e pHash a $p bits, em 64). Pode ser uma cópia ou versão da mesma imagem.", 'indication');
                }
            }
        }
    }

    /** Dois sites com o mesmo identificador de medição ou publicidade. */
    private function sharedTracking(int $inv): void
    {
        $seen = [];
        foreach (DB::all("SELECT f.data, i.type, i.value FROM findings f JOIN indicators i ON i.id = f.indicator_id WHERE f.investigation_id = ? AND f.title = 'Identificadores de medição e publicidade'", [$inv]) as $f) {
            $e = (int) DB::val('SELECT id FROM entities WHERE investigation_id = ? AND entity_key = ?', [$inv, IndicatorParser::hash($f['type'], $f['value'])]);
            foreach (json_decode((string) $f['data'], true)['ids'] ?? [] as $id) {
                foreach ($seen[$id] ?? [] as $other) {
                    self::relate($inv, $other, $e, 'partilha identificador', "Ambos usam o identificador $id, o que sugere gestão comum.", 'indication');
                }
                $seen[$id][] = $e;
            }
        }
    }

    /**
     * Caminhos documentados entre indicadores fornecidos, elementos partilhados e reincidência noutros casos.
     * @return array{paths:array,shared:array,cases:array}
     */
    public function insights(int $inv): array
    {
        $this->load($inv);
        $adj = [];
        foreach ($this->rels as $r) {
            $adj[$r['from_id']][] = [(int) $r['to_id'], $r];
            $adj[$r['to_id']][] = [(int) $r['from_id'], $r];
        }
        $inputs = array_keys(array_filter($this->ents, static fn ($e) => (int) $e['is_input'] === 1));
        $paths = [];
        foreach ($inputs as $i => $a) {
            foreach (array_slice($inputs, $i + 1) as $b) {
                if (($p = $this->path($adj, $a, $b)) !== null) {
                    $paths[] = ['from' => $this->ents[$a]['label'], 'to' => $this->ents[$b]['label'], 'steps' => $p];
                }
            }
        }
        $shared = [];
        foreach ($this->ents as $id => $e) {
            $n = array_unique(array_map(static fn ($x) => $x[0], $adj[$id] ?? []));
            if (in_array($e['type'], ['ip', 'certificate', 'email', 'phone', 'organization', 'threat'], true) && count($n) >= 2) {
                $shared[] = ['type' => $e['type'], 'label' => $e['label'], 'linked' => array_map(fn ($x) => $this->ents[$x]['label'], array_slice(array_values($n), 0, 8))];
            }
        }
        $owner = DB::one('SELECT i.user_id, u.role FROM investigations i JOIN users u ON u.id = i.user_id WHERE i.id = ?', [$inv]);
        $cases = DB::all("SELECT e.type, e.label, i2.id, i2.reference, i2.title FROM entities e JOIN entities e2 ON e2.entity_key = e.entity_key AND e2.investigation_id <> e.investigation_id
            JOIN investigations i2 ON i2.id = e2.investigation_id WHERE e.investigation_id = ? AND e.is_input = 1 AND i2.user_id = ? ORDER BY i2.id DESC LIMIT 20", [$inv, $owner['user_id']]);
        return ['paths' => $paths, 'shared' => $shared, 'cases' => $cases];
    }

    /** Caminho mais curto até 4 ligações, sem atravessar plataformas partilhadas por milhares de sites. */
    private function path(array $adj, int $a, int $b): ?array
    {
        $prev = [$a => null];
        $queue = [[$a, 0]];
        while ($queue) {
            [$n, $d] = array_shift($queue);
            if ($n === $b) {
                $steps = [];
                while ($prev[$n]) {
                    [$n, $r] = $prev[$n];
                    array_unshift($steps, ['from' => $this->ents[$r['from_id']]['label'], 'type' => $r['type'], 'to' => $this->ents[$r['to_id']]['label'], 'why' => $r['explanation'], 'source' => $r['source_name'], 'assertion' => $r['assertion']]);
                }
                return $steps;
            }
            if ($d >= 4 || ($n !== $a && ($this->isHub($n) || count($adj[$n] ?? []) > 60))) {
                continue;
            }
            foreach ($adj[$n] ?? [] as [$m, $r]) {
                if (!array_key_exists($m, $prev)) {
                    $prev[$m] = [$n, $r];
                    $queue[] = [$m, $d + 1];
                }
            }
        }
        return null;
    }

    private function isHub(int $id): bool
    {
        $e = $this->ents[$id];
        if ($e['type'] === 'asn') {
            return true;
        }
        foreach ($this->rels as $r) {
            if ((int) $r['to_id'] === $id && in_array($r['type'], ['servidor DNS', 'servidor de email'], true)) {
                return true; // infraestrutura de fornecedor
            }
        }
        return $e['type'] === 'domain' && Rules::isSharedPlatform($e['label']);
    }
}
