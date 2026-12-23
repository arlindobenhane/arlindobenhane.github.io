<?php
declare(strict_types=1);

namespace App\Modules\Ip;

use App\Engines\{CollectContext, Collector};
use App\Services\{Dns, SourceException};

/** Consultas públicas sobre endereços IP; cada variante é uma tarefa independente. */
final class IpLookups extends Collector
{
    public const VARIANTS = [
        'geo' => 'ipwho.is', 'rdap' => 'RDAP (registos regionais)', 'asn' => 'RIPEstat', 'reverse' => 'DNS inverso', 'internetdb' => 'Shodan InternetDB',
        'dnsbl' => 'Listas DNSBL', 'tor' => 'Tor Project', 'feodo' => 'Feodo Tracker (abuse.ch)', 'private' => 'IANA',
    ];

    public function __construct(private string $variant)
    {
    }

    public function slug(): string { return 'ip.' . $this->variant; }
    public function module(): string { return 'ip'; }
    public function source(): string { return self::VARIANTS[$this->variant]; }

    public function collect(CollectContext $c): void
    {
        $this->{$this->variant}($c, $c->value);
    }

    private function geo(CollectContext $c, string $ip): void
    {
        $url = "https://ipwho.is/$ip?lang=pt-BR";
        $r = $c->http->json($url, ['ttl' => 86400]);
        if (empty($r['success'])) {
            throw new SourceException(SourceException::UNAVAILABLE, 'ipwho.is: ' . ($r['message'] ?? 'pedido recusado') . '.');
        }
        $c->finding(['title' => 'Localização aproximada: ' . implode(', ', array_filter([$r['city'] ?? '', $r['region'] ?? '', $r['country'] ?? ''])), 'category' => 'geolocalizacao', 'assertion' => 'indication', 'url' => $url,
            'description' => 'Estimativa a partir de bases de dados de rede. Indica a zona do operador, não a posição de uma pessoa ou equipamento.' . "\nISP: " . ($r['connection']['isp'] ?? '—') . "\nOrganização: " . ($r['connection']['org'] ?? '—'),
            'data' => ['pais' => $r['country'] ?? null, 'codigo' => $r['country_code'] ?? null, 'cidade' => $r['city'] ?? null, 'lat' => $r['latitude'] ?? null, 'lon' => $r['longitude'] ?? null, 'isp' => $r['connection']['isp'] ?? null, 'asn' => $r['connection']['asn'] ?? null]]);
        $c->self(['pais' => $r['country'] ?? '', 'lat' => $r['latitude'] ?? null, 'lon' => $r['longitude'] ?? null]);
    }

    private function rdap(CollectContext $c, string $ip): void
    {
        $url = "https://rdap.org/ip/$ip";
        $r = $c->http->json($url, ['ttl' => 86400, 'headers' => ['Accept' => 'application/rdap+json']]);
        $orgs = [];
        $abuse = null;
        $walk = static function (array $ents) use (&$walk, &$orgs, &$abuse): void {
            foreach ($ents as $e) {
                foreach ($e['vcardArray'][1] ?? [] as $p) {
                    if (!is_string($p[3] ?? null)) {
                        continue;
                    }
                    if ($p[0] === 'fn' && array_intersect(['registrant', 'administrative'], $e['roles'] ?? [])) {
                        $orgs[] = $p[3];
                    }
                    if ($p[0] === 'email' && in_array('abuse', $e['roles'] ?? [], true)) {
                        $abuse ??= $p[3];
                    }
                }
                $walk($e['entities'] ?? []);
            }
        };
        $walk($r['entities'] ?? []);
        $range = ($r['startAddress'] ?? '?') . ' – ' . ($r['endAddress'] ?? '?');
        $c->finding(['title' => 'Bloco ' . ($r['name'] ?? $range), 'category' => 'registo', 'assertion' => 'fact', 'url' => $url,
            'description' => "Intervalo: $range\nPaís do registo: " . ($r['country'] ?? '—') . "\nTitular: " . (implode(', ', array_unique($orgs)) ?: '—') . "\nContacto para abuso: " . ($abuse ?? '—'),
            'data' => ['nome' => $r['name'] ?? null, 'intervalo' => $range, 'pais' => $r['country'] ?? null, 'titular' => array_values(array_unique($orgs)), 'abuso' => $abuse]]);
        if ($orgs) {
            $c->relate($c->entity('organization', $orgs[0]), $c->self(), 'administra a rede', "O registo regional atribui o intervalo $range a \"{$orgs[0]}\".", $url);
        }
    }

    private function asn(CollectContext $c, string $ip): void
    {
        $url = "https://stat.ripe.net/data/prefix-overview/data.json?resource=$ip";
        $d = $c->http->json($url, ['ttl' => 86400])['data'] ?? [];
        if (empty($d['asns'])) {
            $c->none('O endereço não está anunciado na Internet neste momento.');
            return;
        }
        foreach ($d['asns'] as $a) {
            $label = "AS{$a['asn']} {$a['holder']}";
            $c->finding(['title' => $label, 'category' => 'rede', 'assertion' => 'fact', 'url' => "https://stat.ripe.net/AS{$a['asn']}",
                'description' => "Prefixo anunciado: " . ($d['resource'] ?? '—'), 'data' => ['asn' => $a['asn'], 'titular' => $a['holder'], 'prefixo' => $d['resource'] ?? null]]);
            $c->relate($c->self(), $c->entity('asn', $label), 'anunciado por', "O prefixo {$d['resource']} é anunciado por $label.", $url);
        }
    }

    private function reverse(CollectContext $c, string $ip): void
    {
        $names = $c->dns->query(Dns::reverseName($ip), 'PTR');
        if (!$names) {
            $c->none('Sem nome associado (PTR).');
            return;
        }
        $c->finding(['title' => 'Nome inverso: ' . implode(', ', $names), 'category' => 'dns', 'assertion' => 'fact', 'source' => $c->dns->source, 'description' => 'Nome atribuído pelo operador da rede ao endereço.', 'data' => ['ptr' => $names]]);
        foreach (array_slice($names, 0, 3) as $n) {
            $c->relate($c->self(), $c->entity('domain', strtolower($n)), 'nome inverso', "O registo PTR de $ip é $n.", null, 'fact', $c->dns->source);
        }
    }

    private function internetdb(CollectContext $c, string $ip): void
    {
        $r = $c->http->json("https://internetdb.shodan.io/$ip", ['ttl' => 43200]);
        $url = "https://www.shodan.io/host/$ip";
        $vulns = $r['vulns'] ?? [];
        $c->finding(['title' => count($r['ports'] ?? []) . ' portas observadas', 'category' => 'servicos', 'assertion' => 'fact', 'url' => $url,
            'description' => 'Portas: ' . (implode(', ', $r['ports'] ?? []) ?: '—') . "\nNomes: " . (implode(', ', array_slice($r['hostnames'] ?? [], 0, 15)) ?: '—') . "\nSoftware: " . (implode(', ', $r['cpes'] ?? []) ?: '—') . "\nObservação semanal da Shodan; a plataforma não faz varrimentos.",
            'data' => ['portas' => $r['ports'] ?? [], 'nomes' => $r['hostnames'] ?? [], 'cpe' => $r['cpes'] ?? [], 'etiquetas' => $r['tags'] ?? []]]);
        if ($vulns) {
            $c->finding(['title' => count($vulns) . ' vulnerabilidades potenciais (CVE)', 'category' => 'alerta', 'assertion' => 'indication', 'severity' => 'medium', 'url' => $url,
                'description' => implode(', ', array_slice($vulns, 0, 40)) . "\nInferidas pela versão do software anunciada; podem já estar corrigidas.", 'data' => ['cve' => $vulns]]);
        }
        $risky = array_intersect($r['ports'] ?? [], [21, 23, 445, 1433, 3306, 3389, 5432, 5900, 6379, 9200, 27017]);
        if ($risky) {
            $c->finding(['title' => 'Serviços sensíveis expostos: ' . implode(', ', $risky), 'category' => 'alerta', 'assertion' => 'indication', 'severity' => 'medium', 'url' => $url,
                'description' => 'Bases de dados, acesso remoto ou partilha de ficheiros acessíveis a partir da Internet.']);
        }
    }

    private function dnsbl(CollectContext $c, string $ip): void
    {
        $listed = [];
        $checked = [];
        foreach (['bl.spamcop.net' => 'SpamCop', 'dnsbl.dronebl.org' => 'DroneBL', 'psbl.surriel.com' => 'PSBL'] as $zone => $name) {
            try {
                $a = $c->dns->query(Dns::reverseName($ip, $zone, $zone), 'A');
                $checked[] = $name;
                // 127.255.255.x é recusa do operador da lista, não uma listagem
                if (array_filter($a, static fn ($x) => str_starts_with($x, '127.') && !str_starts_with($x, '127.255.'))) {
                    $listed[] = $name;
                }
            } catch (SourceException) {
            }
        }
        if (!$checked) {
            throw new SourceException(SourceException::UNAVAILABLE, 'Nenhuma lista DNSBL respondeu.', true);
        }
        if (!$listed) {
            $c->none('Não consta em: ' . implode(', ', $checked) . '.');
            return;
        }
        $c->finding(['title' => 'Listado em ' . implode(', ', $listed), 'category' => 'reputacao', 'assertion' => 'indication', 'severity' => count($listed) > 1 ? 'high' : 'medium',
            'description' => 'Listas consultadas: ' . implode(', ', $checked) . '. Endereços dinâmicos podem herdar a reputação de utilizadores anteriores.', 'data' => ['listas' => $listed, 'consultadas' => $checked]]);
    }

    private function tor(CollectContext $c, string $ip): void
    {
        $url = 'https://check.torproject.org/torbulkexitlist';
        if (!in_array($ip, preg_split('/\s+/', $c->http->get($url, ['ttl' => 3600])->body), true)) {
            $c->none('Não é um nó de saída Tor conhecido.');
            return;
        }
        $c->finding(['title' => 'Nó de saída da rede Tor', 'category' => 'reputacao', 'assertion' => 'fact', 'severity' => 'medium', 'url' => $url,
            'description' => 'O tráfego deste endereço pode ter origem em qualquer utilizador da rede Tor.']);
    }

    private function feodo(CollectContext $c, string $ip): void
    {
        $url = 'https://feodotracker.abuse.ch/downloads/ipblocklist.json';
        foreach ($c->http->json($url, ['ttl' => 3600]) as $row) {
            if (($row['ip_address'] ?? '') === $ip) {
                $c->finding(['title' => 'Servidor de comando de botnet: ' . ($row['malware'] ?? '?'), 'category' => 'ameaca', 'assertion' => 'indication', 'severity' => 'high', 'url' => "https://feodotracker.abuse.ch/browse/host/$ip/",
                    'description' => 'Estado: ' . ($row['status'] ?? '—') . '. Visto pela primeira vez em ' . ($row['first_seen'] ?? '—') . '.', 'data' => $row]);
                $c->relate($c->self(), $c->entity('threat', (string) ($row['malware'] ?? 'Botnet')), 'associado a', 'A Feodo Tracker lista este IP como servidor de comando.', $url, 'indication');
                return;
            }
        }
        $c->none('Não consta na lista de servidores de comando de botnets.');
    }

    private function private(CollectContext $c, string $ip): void
    {
        $c->finding(['title' => 'Endereço privado ou reservado', 'category' => 'registo', 'assertion' => 'fact', 'url' => 'https://www.iana.org/assignments/iana-ipv4-special-registry/',
            'description' => "$ip pertence a um intervalo que não é encaminhado na Internet. Só tem significado dentro da rede onde foi observado e não pode ser investigado em fontes públicas."]);
    }
}
