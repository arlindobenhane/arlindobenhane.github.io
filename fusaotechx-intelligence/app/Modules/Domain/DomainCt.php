<?php
declare(strict_types=1);

namespace App\Modules\Domain;

use App\Engines\{CollectContext, Collector};
use App\Services\{IndicatorParser, SourceException};

final class DomainCt extends Collector
{
    public function slug(): string { return 'domain.ct'; }
    public function module(): string { return 'domain'; }
    public function source(): string { return 'Certificate Transparency'; }

    public function collect(CollectContext $c): void
    {
        $d = IndicatorParser::registrable($c->value);
        $names = [];
        $url = 'https://crt.sh/?q=' . rawurlencode($d);
        $source = 'crt.sh';
        try {
            foreach ($c->http->json("https://crt.sh/?q=$d&output=json", ['ttl' => 86400, 'timeout' => 25, 'max' => 8_000_000]) as $row) {
                foreach (explode("\n", (string) ($row['name_value'] ?? '')) as $n) {
                    $names[strtolower(trim($n))] = max($names[strtolower(trim($n))] ?? '', (string) ($row['not_before'] ?? ''));
                }
            }
        } catch (SourceException) {
            $source = 'Cert Spotter';
            $url = "https://api.certspotter.com/v1/issuances?domain=$d&include_subdomains=true&expand=dns_names";
            foreach ($c->http->json($url, ['ttl' => 86400]) as $row) {
                foreach ($row['dns_names'] ?? [] as $n) {
                    $names[strtolower($n)] = max($names[strtolower($n)] ?? '', (string) ($row['not_before'] ?? ''));
                }
            }
        }
        $subs = [];
        foreach ($names as $n => $date) {
            $n = preg_replace('/^\*\./', '', $n);
            if (($n === $d || str_ends_with($n, ".$d")) && preg_match('/^[a-z0-9._-]+$/', $n)) {
                $subs[$n] = max($subs[$n] ?? '', $date);
            }
        }
        if (!$subs) {
            $c->none("Sem certificados públicos registados para $d.");
            return;
        }
        arsort($subs);
        $list = array_keys($subs);
        $c->finding(['title' => count($list) . " nomes em certificados de $d", 'category' => 'subdominios', 'assertion' => 'fact', 'url' => $url, 'source' => $source,
            'description' => "Nomes com certificado público emitido, mais recentes primeiro. Constar aqui não significa que o subdomínio ainda esteja ativo.\n" . implode("\n", array_slice($list, 0, 100)),
            'data' => ['total' => count($list), 'nomes' => array_slice($list, 0, 300)]]);
        $root = $c->entity('domain', $d);
        foreach (array_slice(array_diff($list, [$d]), 0, 20) as $s) {
            $c->relate($root, $c->entity('domain', $s), 'subdomínio', "Foi emitido um certificado público para $s.", $url, 'fact', $source);
        }
        $sensitive = array_values(array_filter($list, static fn ($n) => preg_match('/(^|[.-])(dev|test|staging|stage|admin|vpn|intranet|old|backup|db|git|jenkins|phpmyadmin)([.-]|\d|$)/', $n)));
        if ($sensitive) {
            $c->finding(['title' => 'Subdomínios de administração ou teste publicados', 'category' => 'alerta', 'assertion' => 'indication', 'severity' => 'low', 'url' => $url, 'source' => $source,
                'description' => 'Os nomes sugerem ambientes internos: ' . implode(', ', array_slice($sensitive, 0, 20)) . '. Confirme se devem estar acessíveis publicamente.']);
        }
    }
}
