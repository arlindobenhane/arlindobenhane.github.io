<?php
declare(strict_types=1);

namespace Tests;

use App\Services\{HttpResult, SourceClient, SourceException};

/** Substitui a rede: devolve as respostas dadas por prefixo de URL e conta os pedidos. */
final class FakeClient extends SourceClient
{
    public array $calls = [];

    /** @param array<string,array|string|int|\Closure> $routes prefixo => JSON, corpo de texto, código HTTP ou função(corpo, url) */
    public function __construct(public array $routes = [])
    {
    }

    protected function send(string $url, string $method, ?string $body, array $o): HttpResult
    {
        $this->calls[] = $url;
        foreach ($this->routes as $prefix => $r) {
            if (str_starts_with($url, (string) $prefix)) {
                return match (true) {
                    $r instanceof \Closure => new HttpResult(200, [], $r((string) $body, $url)),
                    is_int($r) => new HttpResult($r, [], ''),
                    is_array($r) => new HttpResult(200, ['content-type' => 'application/json'], json_encode($r)),
                    default => new HttpResult(200, ['content-type' => 'text/html'], $r),
                };
            }
        }
        throw new SourceException(SourceException::UNAVAILABLE, 'Sem rede nos testes.');
    }

    public function multi(array $requests, int $timeout = 9, int $max = 600_000, int $parallel = 30): array
    {
        return array_map(function ($r) {
            try {
                return $this->send($r[0], isset($r[2]) ? 'POST' : 'GET', $r[2] ?? null, []);
            } catch (SourceException) {
                return null;
            }
        }, $requests);
    }

    /** Respostas DoH para um conjunto de registos: ['exemplo.org|A' => ['1.2.3.4']] */
    public static function dns(array $records): array
    {
        $code = ['A' => 1, 'NS' => 2, 'PTR' => 12, 'MX' => 15, 'TXT' => 16];
        $out = [];
        foreach ($records as $k => $values) {
            [$n, $t] = explode('|', $k);
            $out['https://dns.google/resolve?' . http_build_query(['name' => $n, 'type' => $t])] = ['Status' => 0, 'Answer' => array_map(static fn ($v) => ['type' => $code[$t], 'data' => $v], $values)];
        }
        return $out + ['https://dns.google/resolve?' => ['Status' => 0]];
    }
}
