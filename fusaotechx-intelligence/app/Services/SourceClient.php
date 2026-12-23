<?php
declare(strict_types=1);

namespace App\Services;

use App\Core\{Config, DB};

/**
 * Cliente HTTP único para todas as fontes: cache, quotas, limites de tamanho e tempo,
 * redirecionamentos revalidados e tradução de erros para estados legíveis.
 */
class SourceClient
{
    public int $lastStatus = 0;
    public bool $allCached = true;

    /**
     * Opções: headers, method, body, ttl (s), timeout, max (bytes), integration (slug a debitar),
     * accept (códigos HTTP tratados como resposta válida), nocache.
     */
    public function request(string $url, array $o = []): HttpResult
    {
        $method = $o['method'] ?? 'GET';
        $body = $o['body'] ?? null;
        $ttl = $o['ttl'] ?? 21600;
        $key = hash('sha256', $method . '|' . $url . '|' . $body);

        if ($ttl > 0 && ($hit = $this->fromCache($key))) {
            $this->lastStatus = $hit->status;
            return $this->interpret($hit, $o);
        }
        $this->allCached = false;
        if (!empty($o['integration'])) {
            IntegrationManager::consume($o['integration']);
        }
        $res = $this->follow($url, $method, $body, $o);
        $this->lastStatus = $res->status;
        if ($ttl > 0 && ($res->status === 200 || $res->status === 404) && strlen($res->body) < 1_500_000) {
            DB::q(
                'REPLACE INTO source_cache (cache_key, http_status, headers, body, fetched_at, expires_at)
                 VALUES (?, ?, ?, ?, NOW(), DATE_ADD(NOW(), INTERVAL ? SECOND))',
                [$key, $res->status, to_json(['h' => $res->headers, 'u' => $res->url, 'r' => $res->redirects]), $res->body, $ttl]
            );
        }
        return $this->interpret($res, $o);
    }

    public function get(string $url, array $o = []): HttpResult
    {
        return $this->request($url, $o);
    }

    public function json(string $url, array $o = []): array
    {
        $o['headers'] = ['Accept' => 'application/json'] + ($o['headers'] ?? []);
        return $this->request($url, $o)->json();
    }

    private function fromCache(string $key): ?HttpResult
    {
        $row = DB::one('SELECT * FROM source_cache WHERE cache_key = ? AND expires_at > NOW()', [$key]);
        if (!$row) {
            return null;
        }
        $m = json_decode((string) $row['headers'], true) ?: [];
        return new HttpResult((int) $row['http_status'], $m['h'] ?? [], (string) $row['body'], $m['u'] ?? '', $m['r'] ?? [], true);
    }

    private function interpret(HttpResult $r, array $o): HttpResult
    {
        if (($r->status >= 200 && $r->status < 300) || in_array($r->status, $o['accept'] ?? [], true)) {
            return $r;
        }
        throw match (true) {
            $r->status === 404 => new SourceException(SourceException::NO_RESULTS, 'A fonte não tem registo deste indicador.'),
            $r->status === 429 => new SourceException(SourceException::LIMIT, 'A fonte atingiu o limite de consultas (HTTP 429).', true),
            in_array($r->status, [401, 403], true) => new SourceException(SourceException::UNAVAILABLE, "A fonte recusou o acesso (HTTP {$r->status})." . (!empty($o['integration']) ? ' Verifique a chave em Integrações.' : '')),
            $r->status >= 500 => new SourceException(SourceException::UNAVAILABLE, "A fonte está com erro (HTTP {$r->status}).", true),
            default => new SourceException(SourceException::UNAVAILABLE, "A fonte respondeu com HTTP {$r->status}."),
        };
    }

    private function follow(string $url, string $method, ?string $body, array $o): HttpResult
    {
        $redirects = [];
        for ($i = 0; $i <= 5; $i++) {
            $res = $this->send($url, $method, $body, $o);
            $location = $res->headers['location'] ?? '';
            if ($res->status < 300 || $res->status >= 400 || $location === '') {
                return new HttpResult($res->status, $res->headers, $res->body, $url, $redirects);
            }
            $next = self::absolute($url, $location);
            $redirects[] = ['status' => $res->status, 'from' => $url, 'to' => $next];
            // As credenciais nunca seguem um redirecionamento para outro host.
            if (parse_url($next, PHP_URL_HOST) !== parse_url($url, PHP_URL_HOST)) {
                $o['headers'] = array_intersect_key($o['headers'] ?? [], ['Accept' => 1]);
            }
            if ($res->status === 303 || ($method === 'POST' && $res->status < 307)) {
                $method = 'GET';
                $body = null;
            }
            $url = $next;
        }
        throw new SourceException(SourceException::UNAVAILABLE, 'Demasiados redirecionamentos.');
    }

    public static function absolute(string $base, string $rel): string
    {
        $rel = trim($rel);
        if (preg_match('#^[a-z][a-z0-9+.-]*:#i', $rel)) {
            return $rel;
        }
        $p = parse_url($base);
        $scheme = $p['scheme'] ?? 'https';
        $root = $scheme . '://' . ($p['host'] ?? '') . (isset($p['port']) ? ':' . $p['port'] : '');
        if (str_starts_with($rel, '//')) {
            return $scheme . ':' . $rel;
        }
        if ($rel === '' || $rel[0] === '#') {
            return $base;
        }
        if ($rel[0] === '/') {
            return $root . $rel;
        }
        if ($rel[0] === '?') {
            return $root . ($p['path'] ?? '/') . $rel;
        }
        return $root . preg_replace('#[^/]*$#', '', $p['path'] ?? '/') . $rel;
    }

    /**
     * Muitos pedidos em paralelo (POST quando há corpo) a hosts escolhidos pela aplicação (catálogos e DNS), nunca a URLs do utilizador.
     * Não segue redirecionamentos. Um pedido sem resposta devolve null.
     *
     * @param array<array-key,array{0:string,1?:array<string,string>,2?:?string}> $requests chave => [url, cabeçalhos, corpo]
     * @return array<array-key,HttpResult|null>
     */
    public function multi(array $requests, int $timeout = 9, int $max = 600_000, int $parallel = 30): array
    {
        $this->allCached = false;
        $out = array_fill_keys(array_keys($requests), null);
        $queue = $requests;
        $live = [];
        $mh = curl_multi_init();
        $proxy = (string) Config::env('OUTBOUND_PROXY');
        do {
            while ($queue && count($live) < $parallel) {
                $key = array_key_first($queue);
                [$url, $headers, $post] = $queue[$key] + [1 => [], 2 => null];
                unset($queue[$key]);
                $state = (object) ['key' => $key, 'url' => $url, 'headers' => [], 'body' => ''];
                $ch = curl_init($url);
                curl_setopt_array($ch, [
                    CURLOPT_HTTPHEADER => array_map(static fn ($k, $v) => "$k: $v", array_keys($headers), $headers),
                    CURLOPT_USERAGENT => config('app.user_agent'),
                    CURLOPT_CONNECTTIMEOUT => 5,
                    CURLOPT_TIMEOUT => $timeout,
                    CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
                    CURLOPT_FOLLOWLOCATION => false,
                    CURLOPT_ENCODING => '',
                    CURLOPT_PROXY => $proxy,
                    CURLOPT_HEADERFUNCTION => static function ($ch, $line) use ($state) {
                        if (str_contains($line, ':')) {
                            [$k, $v] = explode(':', $line, 2);
                            $state->headers[strtolower(trim($k))] = trim($v);
                            if (strcasecmp(trim($k), 'set-cookie') === 0) {
                                $state->headers['cookies'] = ltrim(($state->headers['cookies'] ?? '') . '; ' . trim(strtok($v, ';')), '; ');
                            }
                        }
                        return strlen($line);
                    },
                    CURLOPT_WRITEFUNCTION => static function ($ch, $chunk) use ($state, $max) {
                        $state->body .= $chunk;
                        return strlen($state->body) > $max ? 0 : strlen($chunk);
                    },
                ]);
                if ($post !== null) {
                    curl_setopt($ch, CURLOPT_POSTFIELDS, $post);
                }
                curl_multi_add_handle($mh, $ch);
                $live[spl_object_id($ch)] = [$ch, $state];
            }
            curl_multi_exec($mh, $running);
            while ($info = curl_multi_info_read($mh)) {
                [$ch, $state] = $live[spl_object_id($info['handle'])];
                unset($live[spl_object_id($info['handle'])]);
                $ip = (string) curl_getinfo($ch, CURLINFO_PRIMARY_IP);
                $cut = $info['result'] === CURLE_WRITE_ERROR;
                if (($info['result'] === CURLE_OK || $cut) && ($proxy !== '' || NetGuard::isPublicIp($ip))) {
                    $out[$state->key] = new HttpResult((int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE), $state->headers, $state->body, $state->url);
                }
                curl_multi_remove_handle($mh, $ch);
                curl_close($ch);
            }
            if ($live) {
                curl_multi_select($mh, 0.5);
            }
        } while ($live || $queue);
        curl_multi_close($mh);
        return $out;
    }

    /** Um único pedido, sem seguir redirecionamentos. Substituível nos testes. */
    protected function send(string $url, string $method, ?string $body, array $o): HttpResult
    {
        $p = parse_url($url);
        $scheme = strtolower($p['scheme'] ?? '');
        if (!$p || !in_array($scheme, ['http', 'https'], true) || empty($p['host']) || isset($p['user'])) {
            throw new SourceException(SourceException::UNAVAILABLE, 'URL inválido ou esquema não suportado.');
        }
        $port = $p['port'] ?? ($scheme === 'https' ? 443 : 80);
        if (!in_array($port, [80, 443, 8080, 8443, 8888], true)) {
            throw new SourceException(SourceException::UNAVAILABLE, "Porta $port não permitida.");
        }
        $ip = NetGuard::resolve($p['host']);

        $max = $o['max'] ?? 3_000_000;
        $headers = [];
        $data = '';
        $truncated = false;
        $ch = curl_init($url);
        $send = [];
        foreach ($o['headers'] ?? [] as $k => $v) {
            $send[] = "$k: $v";
        }
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HTTPHEADER => $send,
            CURLOPT_USERAGENT => config('app.user_agent'),
            CURLOPT_CONNECTTIMEOUT => 8,
            CURLOPT_TIMEOUT => $o['timeout'] ?? 20,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_ENCODING => '',
            CURLOPT_HEADERFUNCTION => function ($ch, $line) use (&$headers) {
                if (str_contains($line, ':')) {
                    [$k, $v] = explode(':', $line, 2);
                    $k = strtolower(trim($k));
                    $headers[$k] = isset($headers[$k]) ? $headers[$k] . "\n" . trim($v) : trim($v);
                }
                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION => function ($ch, $chunk) use (&$data, &$truncated, $max) {
                $data .= $chunk;
                if (strlen($data) > $max) {
                    $truncated = true;
                    return 0;
                }
                return strlen($chunk);
            },
        ]);
        if ($ip !== null && !filter_var(trim($p['host'], '[]'), FILTER_VALIDATE_IP)) {
            curl_setopt($ch, CURLOPT_RESOLVE, ["{$p['host']}:$port:" . (str_contains($ip, ':') ? "[$ip]" : $ip)]);
        }
        if ($body !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        }
        if ($proxy = Config::env('OUTBOUND_PROXY')) {
            curl_setopt($ch, CURLOPT_PROXY, $proxy);
        } else {
            curl_setopt($ch, CURLOPT_PROXY, '');
        }
        curl_exec($ch);
        $errno = curl_errno($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        if ($errno && !$truncated) {
            $why = match ($errno) {
                CURLE_OPERATION_TIMEOUTED => 'tempo de resposta esgotado',
                CURLE_COULDNT_RESOLVE_HOST => 'o nome não resolve',
                CURLE_COULDNT_CONNECT => 'ligação recusada',
                CURLE_SSL_CONNECT_ERROR, CURLE_SSL_CACERT, CURLE_SSL_PEER_CERTIFICATE => 'erro de certificado TLS',
                CURLE_RECV_ERROR, CURLE_SEND_ERROR, CURLE_GOT_NOTHING, CURLE_PARTIAL_FILE => 'a ligação foi interrompida',
                CURLE_TOO_MANY_REDIRECTS => 'demasiados redirecionamentos',
                default => "erro de rede n.º $errno",
            };
            throw new SourceException(SourceException::UNAVAILABLE, "Sem resposta de {$p['host']}: $why.", true);
        }
        if ($truncated) {
            $headers['x-truncated'] = '1';
        }
        return new HttpResult($status, $headers, $data, $url);
    }
}
