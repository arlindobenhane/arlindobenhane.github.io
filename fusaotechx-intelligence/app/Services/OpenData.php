<?php
declare(strict_types=1);

namespace App\Services;

/** Dados das ferramentas de código aberto: ficheiros incluídos em resources/oss e listas públicas descarregadas uma vez por dia. */
final class OpenData
{
    private static array $files = [];

    public static function load(string $name): array
    {
        return self::$files[$name] ??= json_decode((string) file_get_contents(base_path("resources/oss/$name.json")), true) ?: [];
    }

    public static function isDisposableMail(string $domain): bool
    {
        $list = "\n" . file_get_contents(base_path('resources/oss/emails-descartaveis.txt'));
        return str_contains($list, "\n$domain\n") || str_contains($list, "\n" . IndicatorParser::registrable($domain) . "\n");
    }

    /** Lista remota em texto, guardada em disco. Se a atualização falhar, usa a cópia anterior. */
    public static function remote(SourceClient $http, string $url, int $ttl = 86400): string
    {
        $dir = storage_path('cache/listas');
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        $file = $dir . '/' . hash('sha256', $url) . '.txt';
        if (is_file($file) && filemtime($file) > time() - $ttl) {
            return (string) file_get_contents($file);
        }
        try {
            $body = "\n" . str_replace("\r", '', $http->get($url, ['ttl' => 0, 'timeout' => 45, 'max' => 45_000_000])->body) . "\n";
        } catch (SourceException $e) {
            if (is_file($file)) {
                return (string) file_get_contents($file);
            }
            throw $e;
        }
        @file_put_contents($file, $body, LOCK_EX);
        return $body;
    }

    /** @param string[] $list endereços ou redes CIDR */
    public static function ipInList(string $ip, array $list): ?string
    {
        $bin = @inet_pton($ip);
        if ($bin === false) {
            return null;
        }
        foreach ($list as $net) {
            [$base, $bits] = explode('/', $net, 2) + [1 => null];
            if ($bits === null) {
                if ($base === $ip) {
                    return $net;
                }
                continue;
            }
            $b = @inet_pton($base);
            if ($b === false || strlen($b) !== strlen($bin)) {
                continue;
            }
            $bits = (int) $bits;
            $bytes = intdiv($bits, 8);
            if (substr($b, 0, $bytes) !== substr($bin, 0, $bytes)) {
                continue;
            }
            $rest = $bits % 8;
            if ($rest === 0 || (ord($b[$bytes]) >> (8 - $rest)) === (ord($bin[$bytes]) >> (8 - $rest))) {
                return $net;
            }
        }
        return null;
    }

    /** Expressão regular vinda dos dados: devolve null se não for compatível com o PHP, em vez de falhar. */
    public static function match(string $pattern, string $subject, string $flags = 'i'): ?array
    {
        $r = @preg_match('~' . str_replace('~', '\~', $pattern) . '~' . $flags, $subject, $m);
        return $r === 1 ? $m : null;
    }
}
