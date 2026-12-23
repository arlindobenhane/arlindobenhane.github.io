<?php
declare(strict_types=1);

namespace App\Modules\Domain;

use App\Engines\{CollectContext, Collector};

/** Internet Archive: serve domínios e URLs. */
final class DomainArchive extends Collector
{
    public function __construct(private string $type)
    {
    }

    public function slug(): string { return $this->type . '.archive'; }
    public function module(): string { return $this->type; }
    public function source(): string { return 'Internet Archive (Wayback Machine)'; }

    public function collect(CollectContext $c): void
    {
        $target = $c->value;
        $q = static fn (int $limit) => 'https://web.archive.org/cdx/search/cdx?' . http_build_query(['url' => $target, 'output' => 'json', 'fl' => 'timestamp,original,statuscode', 'filter' => 'statuscode:200', 'collapse' => 'timestamp:4', 'limit' => $limit]);
        $rows = json_decode($c->http->get($q(40), ['ttl' => 86400, 'timeout' => 25])->body, true) ?: [];
        array_shift($rows);
        if (!$rows) {
            $c->none('Sem cópias arquivadas.');
            return;
        }
        $fmt = static fn (string $t) => substr($t, 6, 2) . '/' . substr($t, 4, 2) . '/' . substr($t, 0, 4);
        $years = [];
        foreach ($rows as [$ts, $orig]) {
            $years[substr($ts, 0, 4)] = "https://web.archive.org/web/$ts/$orig";
        }
        $first = $rows[0];
        $c->finding(['title' => 'Primeira cópia arquivada: ' . $fmt($first[0]), 'category' => 'historico', 'assertion' => 'fact', 'url' => "https://web.archive.org/web/{$first[0]}/{$first[1]}",
            'description' => 'Existem cópias com conteúdo nos anos: ' . implode(', ', array_keys($years)) . '. O conteúdo ou o titular podem ter mudado entre elas.',
            'data' => ['primeira' => $fmt($first[0]), 'anos' => $years]]);
    }
}
