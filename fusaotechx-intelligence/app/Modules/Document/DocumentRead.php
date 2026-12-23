<?php
declare(strict_types=1);

namespace App\Modules\Document;

use App\Engines\{CollectContext, Collector};
use App\Services\{DocumentReader, TextIndicators};

/** Documentos (document.read) e texto colado ou reconhecido por OCR (text.extract). */
final class DocumentRead extends Collector
{
    public function __construct(private bool $isText)
    {
    }

    public function slug(): string { return $this->isText ? 'text.extract' : 'document.read'; }
    public function module(): string { return 'document'; }
    public function source(): string { return $this->isText ? 'Extração por padrões' : 'Leitura local do documento'; }

    public function collect(CollectContext $c): void
    {
        $doc = ['text' => $c->value, 'meta' => [], 'warnings' => []];
        $origin = 'Texto fornecido';
        $owner = null;
        if (!$this->isText) {
            $f = $c->file();
            $doc = DocumentReader::read($f['path'], $f['mime']);
            $origin = $f['original_name'];
            $owner = $c->self();
            $words = preg_match_all('/\p{L}+/u', $doc['text']);
            $c->finding(['title' => "Documento lido: $words palavras", 'category' => 'tecnico', 'assertion' => 'fact', 'description' => excerpt($doc['text'], 1500) ?: 'Sem texto extraível.', 'data' => ['palavras' => $words, 'sha256' => $f['sha256'], 'formato' => $f['mime']]]);
            if ($doc['meta']) {
                $c->finding(['title' => 'Metadados do documento', 'category' => 'metadados', 'assertion' => 'fact', 'description' => implode("\n", array_map(static fn ($k, $v) => "$k: $v", array_keys($doc['meta']), $doc['meta'])) . "\nOs metadados são declarados pelo programa que gravou o ficheiro e podem ser alterados.", 'data' => $doc['meta']]);
            }
            if ($doc['warnings']) {
                $active = (bool) preg_grep('/JavaScript|programas|macros|remoto/', $doc['warnings']);
                $c->finding(['title' => $active ? 'O documento contém conteúdo ativo' : 'Particularidades do ficheiro', 'category' => $active ? 'alerta' : 'tecnico', 'assertion' => 'fact', 'severity' => $active ? 'medium' : 'none', 'description' => implode("\n", $doc['warnings']) . "\nNada foi executado."]);
            }
        }
        $found = array_filter(TextIndicators::extract($doc['text']));
        if (!$found) {
            if ($this->isText) {
                $c->none('Não foram encontrados indicadores no texto.');
            }
            return;
        }
        $labels = ['url' => 'URLs', 'email' => 'Emails', 'ip' => 'Endereços IP', 'domain' => 'Domínios', 'phone' => 'Telefones', 'hash' => 'Hashes', 'date' => 'Datas', 'organization' => 'Organizações'];
        $c->finding(['title' => array_sum(array_map('count', $found)) . ' elementos extraídos', 'category' => 'extracao', 'assertion' => 'fact',
            'description' => implode("\n", array_map(static fn ($k, $v) => $labels[$k] . ': ' . implode(', ', $v), array_keys($found), $found)) . "\nExtração por padrões: confirme no original.", 'data' => $found]);
        $map = ['url' => 5, 'domain' => 5, 'ip' => 5, 'email' => 20, 'phone' => 20, 'hash' => 10, 'organization' => 20];
        foreach ($map as $type => $max) {
            foreach (array_slice($found[$type] ?? [], 0, 25) as $i => $v) {
                $e = $c->entity($type, $v);
                if ($owner) {
                    $c->relate($owner, $e, 'menciona', "O documento \"$origin\" contém este elemento.");
                }
                if ($i < $max && in_array($type, ['url', 'domain', 'ip'], true)) {
                    $c->discover($type, $v, 'Mencionado em: ' . excerpt($origin, 100));
                }
            }
        }
    }
}
