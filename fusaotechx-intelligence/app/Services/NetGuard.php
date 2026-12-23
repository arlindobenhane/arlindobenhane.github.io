<?php
declare(strict_types=1);

namespace App\Services;

use App\Core\Config;

/** Impede que URLs fornecidos pelo utilizador alcancem a rede interna do servidor (SSRF). */
final class NetGuard
{
    public static function isPublicIp(string $ip): bool
    {
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            return false;
        }
        $bin = inet_pton($ip);
        if (strlen($bin) === 16) {
            // IPv4 embutido em IPv6: mapeado, 6to4 e NAT64.
            if (str_starts_with($bin, str_repeat("\0", 10) . "\xff\xff") || str_starts_with($bin, "\x00\x64\xff\x9b")) {
                return self::isPublicIp(inet_ntop(substr($bin, 12)));
            }
            if (str_starts_with($bin, "\x20\x02")) {
                return self::isPublicIp(inet_ntop(substr($bin, 2, 4)));
            }
            return (ord($bin[0]) & 0xe0) === 0x20; // só unicast global 2000::/3
        }
        $n = ip2long($ip);
        foreach ([['100.64.0.0', 10], ['192.0.0.0', 24], ['198.18.0.0', 15], ['224.0.0.0', 4]] as [$net, $bits]) {
            if (($n >> (32 - $bits)) === (ip2long($net) >> (32 - $bits))) {
                return false;
            }
        }
        return true;
    }

    /** Resolve o host e devolve um IP público a fixar na ligação; lança exceção se não houver. */
    public static function resolve(string $host): ?string
    {
        $host = trim($host, '[]');
        if (filter_var($host, FILTER_VALIDATE_IP)) {
            if (!self::isPublicIp($host)) {
                throw new SourceException(SourceException::UNAVAILABLE, 'Destino recusado: endereço de rede privada ou reservada.');
            }
            return $host;
        }
        if (!str_contains($host, '.') || preg_match('/(^|\.)(localhost|local|internal|localdomain|home|lan)$|^[\d.]+$|^0x/i', $host)) {
            throw new SourceException(SourceException::UNAVAILABLE, 'Destino recusado: nome de host interno ou inválido.');
        }
        if (Config::env('OUTBOUND_PROXY')) {
            return null; // com proxy de saída, é o proxy que resolve e filtra
        }
        $ips = gethostbynamel($host) ?: [];
        if (!$ips) {
            foreach (@dns_get_record($host, DNS_AAAA) ?: [] as $r) {
                $ips[] = $r['ipv6'];
            }
        }
        if (!$ips) {
            throw new SourceException(SourceException::UNAVAILABLE, "O nome $host não resolve para nenhum endereço.");
        }
        foreach ($ips as $ip) {
            if (!self::isPublicIp($ip)) {
                throw new SourceException(SourceException::UNAVAILABLE, 'Destino recusado: o nome resolve para uma rede privada.');
            }
        }
        return $ips[0];
    }
}
