<?php
declare(strict_types=1);

namespace App\Services;

/** Consultas DNS: resolvedor do servidor e, se falhar, DNS-over-HTTPS. */
class Dns
{
    private const TYPES = ['A' => DNS_A, 'AAAA' => DNS_AAAA, 'MX' => DNS_MX, 'NS' => DNS_NS, 'TXT' => DNS_TXT, 'CNAME' => DNS_CNAME, 'SOA' => DNS_SOA, 'PTR' => DNS_PTR, 'CAA' => DNS_CAA];

    /** Nome da fonte efetivamente usada na última consulta. */
    public string $source = 'DNS (resolvedor do servidor)';

    public function __construct(private SourceClient $http)
    {
    }

    /** @return string[] valores do registo, em texto; vazio se não existir */
    public function query(string $name, string $type): array
    {
        $native = \App\Core\Config::env('OUTBOUND_PROXY') ? false : @dns_get_record($name, self::TYPES[$type]);
        if ($native !== false && $native !== []) {
            $this->source = 'DNS (resolvedor do servidor)';
            $out = [];
            foreach ($native as $r) {
                if (($r['type'] ?? '') !== $type) {
                    continue;
                }
                $out[] = match ($type) {
                    'A' => $r['ip'], 'AAAA' => $r['ipv6'],
                    'MX' => $r['pri'] . ' ' . $r['target'],
                    'TXT' => $r['txt'],
                    'SOA' => $r['mname'] . ' ' . $r['rname'] . ' ' . $r['serial'],
                    'CAA' => $r['flags'] . ' ' . $r['tag'] . ' "' . $r['value'] . '"',
                    default => $r['target'],
                };
            }
            return $out;
        }
        // Lista vazia ou erro: o DoH distingue "não existe" de "o resolvedor falhou".
        return $this->doh($name, $type);
    }

    /**
     * Muitos nomes de uma vez, em paralelo, por DNS-over-HTTPS.
     *
     * @param string[] $names
     * @return array<string,string[]|null> null = sem resposta; [] = não existe
     */
    public function bulk(array $names, string $type = 'A'): array
    {
        $code = ['A' => 1, 'CNAME' => 5, 'MX' => 15, 'SRV' => 33][$type];
        $req = [];
        foreach (array_unique($names) as $n) {
            $req[$n] = ['https://dns.google/resolve?' . http_build_query(['name' => $n, 'type' => $type]), ['Accept' => 'application/dns-json']];
        }
        $out = [];
        foreach ($this->http->multi($req, 6, 60_000, 40) as $n => $r) {
            $j = $r && $r->status === 200 ? json_decode($r->body, true) : null;
            if (!is_array($j) || !in_array($j['Status'] ?? 2, [0, 3], true)) {
                $out[$n] = null;
                continue;
            }
            $out[$n] = [];
            foreach ($j['Answer'] ?? [] as $a) {
                if (($a['type'] ?? 0) === $code) {
                    $out[$n][] = strtolower(preg_replace('/\.$/', '', (string) $a['data']));
                }
            }
        }
        return $out;
    }

    private function doh(string $name, string $type): array
    {
        $q = http_build_query(['name' => $name, 'type' => $type]);
        $last = null;
        foreach (['dns.google' => "https://dns.google/resolve?$q", 'cloudflare-dns.com' => "https://cloudflare-dns.com/dns-query?$q"] as $label => $url) {
            try {
                $r = $this->http->json($url, ['headers' => ['Accept' => 'application/dns-json'], 'ttl' => 1800, 'timeout' => 8]);
                if (!in_array($r['Status'] ?? 2, [0, 3], true)) {
                    throw new SourceException(SourceException::UNAVAILABLE, "O DNS de $name respondeu com erro (RCODE {$r['Status']}).");
                }
                $this->source = "DNS-over-HTTPS ($label)";
                $code = ['A' => 1, 'NS' => 2, 'CNAME' => 5, 'SOA' => 6, 'PTR' => 12, 'MX' => 15, 'TXT' => 16, 'AAAA' => 28, 'CAA' => 257][$type];
                $out = [];
                foreach ($r['Answer'] ?? [] as $a) {
                    if (($a['type'] ?? 0) === $code) {
                        $d = (string) $a['data'];
                        $out[] = $type === 'TXT' ? str_replace(['" "', '"'], '', $d) : preg_replace('/\.$/', '', $d);
                    }
                }
                return $out;
            } catch (SourceException $e) {
                $last = $e;
            }
        }
        throw $last;
    }

    public static function reverseName(string $ip, string $suffix4 = 'in-addr.arpa', string $suffix6 = 'ip6.arpa'): string
    {
        if (str_contains($ip, ':')) {
            return implode('.', array_reverse(str_split(bin2hex(inet_pton($ip))))) . '.' . $suffix6;
        }
        return implode('.', array_reverse(explode('.', $ip))) . '.' . $suffix4;
    }
}
