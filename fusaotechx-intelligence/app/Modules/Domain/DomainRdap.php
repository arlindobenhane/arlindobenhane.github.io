<?php
declare(strict_types=1);

namespace App\Modules\Domain;

use App\Core\Config;
use App\Engines\{CollectContext, Collector};
use App\Services\{IndicatorParser, NetGuard, SourceException};

final class DomainRdap extends Collector
{
    public function slug(): string { return 'domain.rdap'; }
    public function module(): string { return 'domain'; }
    public function source(): string { return 'RDAP / WHOIS'; }

    public function collect(CollectContext $c): void
    {
        $d = IndicatorParser::registrable($c->value);
        $url = 'https://rdap.org/domain/' . $d;
        try {
            $r = $c->http->json($url, ['ttl' => 86400, 'headers' => ['Accept' => 'application/rdap+json']]);
        } catch (SourceException $e) {
            if ($e->outcome !== SourceException::NO_RESULTS) {
                throw $e;
            }
            $this->whois($c, $d); // TLD sem RDAP (é o caso de muitos ccTLD) ou domínio livre
            return;
        }
        $dates = [];
        foreach ($r['events'] ?? [] as $ev) {
            $dates[$ev['eventAction'] ?? ''] = $ev['eventDate'] ?? '';
        }
        [$registrar, $holder] = [self::entity($r, 'registrar'), self::entity($r, 'registrant')];
        $this->report($c, $d, [
            'registrador' => $registrar, 'titular' => $holder,
            'criado' => $dates['registration'] ?? null, 'alterado' => $dates['last changed'] ?? null, 'expira' => $dates['expiration'] ?? null,
            'estado' => $r['status'] ?? [], 'nameservers' => array_column($r['nameservers'] ?? [], 'ldhName'),
            'dnssec' => isset($r['secureDNS']['delegationSigned']) ? ($r['secureDNS']['delegationSigned'] ? 'ativo' : 'inativo') : null,
        ], $url, 'RDAP (rdap.org)');
    }

    private function report(CollectContext $c, string $d, array $data, ?string $url, string $source): void
    {
        $age = !empty($data['criado']) && ($ts = strtotime($data['criado'])) ? (int) floor((time() - $ts) / 86400) : null;
        $lines = [];
        foreach (['registrador' => 'Registrador', 'titular' => 'Titular', 'criado' => 'Criado', 'alterado' => 'Alterado', 'expira' => 'Expira', 'dnssec' => 'DNSSEC'] as $k => $label) {
            if (!empty($data[$k])) {
                $v = in_array($k, ['criado', 'alterado', 'expira'], true) ? fmt_date($data[$k], 'd/m/Y') : $data[$k];
                $lines[] = "$label: " . ($v === '—' ? $data[$k] : $v);
            }
        }
        $c->finding(['title' => "Registo do domínio $d", 'category' => 'registo', 'assertion' => 'fact', 'url' => $url, 'source' => $source,
            'description' => implode("\n", $lines), 'data' => $data + ['idade_dias' => $age]]);
        if ($age !== null && $age < 90) {
            $c->finding(['title' => "Domínio registado há $age dias", 'category' => 'alerta', 'assertion' => 'indication', 'severity' => $age < 30 ? 'medium' : 'low', 'url' => $url, 'source' => $source,
                'description' => 'Domínios muito recentes são frequentes em fraude, mas também em projetos novos legítimos.', 'data' => ['idade_dias' => $age]]);
        }
        if (!empty($data['titular'])) {
            $hidden = preg_match('/privacy|redacted|proxy|protected|not disclosed|withheld/i', $data['titular']);
            if (!$hidden) {
                $c->relate($c->entity('organization', $data['titular']), $c->entity('domain', $d), 'titular declarado', "O registo público de $d indica \"{$data['titular']}\" como titular.", $url, 'fact', $source);
            }
        }
    }

    private static function entity(array $r, string $role): ?string
    {
        foreach ($r['entities'] ?? [] as $e) {
            if (in_array($role, $e['roles'] ?? [], true)) {
                $card = [];
                foreach ($e['vcardArray'][1] ?? [] as $p) {
                    if (is_string($p[3] ?? null) && $p[3] !== '') {
                        $card[$p[0]] = $p[3];
                    }
                }
                return $card['org'] ?? $card['fn'] ?? null;
            }
        }
        return null;
    }

    private function whois(CollectContext $c, string $d): void
    {
        if (Config::env('OUTBOUND_PROXY')) {
            throw new SourceException(SourceException::UNAVAILABLE, 'O TLD não disponibiliza RDAP e o WHOIS (porta 43) não atravessa o proxy.');
        }
        $tld = substr(strrchr($d, '.'), 1);
        $iana = self::ask('whois.iana.org', $tld);
        if (!preg_match('/^(?:refer|whois):\s*(\S+)/mi', $iana, $m)) {
            $c->none("O registo .$tld não disponibiliza RDAP nem WHOIS público.");
            return;
        }
        $text = utf8(self::ask($m[1], $d));
        if (trim($text) === '' || preg_match('/no match|not found|no entries|no object found|no data found|is free|available for/i', $text)) {
            $c->none("Sem registo de $d em {$m[1]}.");
            return;
        }
        $pick = static function (string $re) use ($text): ?string {
            return preg_match('/^\s*(?:' . $re . ')\s*:\s*(\S.*)$/mi', $text, $x) ? trim($x[1]) : null;
        };
        preg_match_all('/^\s*(?:name server|nserver)s?\s*:\s*(\S+)/mi', $text, $ns);
        $this->report($c, $d, [
            'registrador' => $pick('registrar|sponsoring registrar'), 'titular' => $pick('registrant organi[sz]ation|registrant name|registrant|holder'),
            'criado' => $pick('creation date|created|registered on|created on|registration date'), 'alterado' => $pick('updated date|last updated|modified|changed'),
            'expira' => $pick('registry expiry date|expiry date|expiration date|expires|paid-till|expires on'), 'nameservers' => array_map('strtolower', $ns[1]),
            'whois' => mb_substr($text, 0, 4000),
        ], null, "WHOIS ({$m[1]})");
    }

    private static function ask(string $server, string $query): string
    {
        $ip = NetGuard::resolve($server);
        $fp = @stream_socket_client('tcp://' . (str_contains($ip, ':') ? "[$ip]" : $ip) . ':43', $n, $err, 6);
        if (!$fp) {
            throw new SourceException(SourceException::UNAVAILABLE, "WHOIS de $server inacessível: o alojamento pode bloquear a porta 43.");
        }
        stream_set_timeout($fp, 8);
        fwrite($fp, $query . "\r\n");
        $out = (string) stream_get_contents($fp, 65536);
        fclose($fp);
        return $out;
    }
}
