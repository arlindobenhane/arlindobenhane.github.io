<?php
declare(strict_types=1);

namespace App\Core;

final class RateLimiter
{
    /** Regista uma tentativa e devolve false se o limite foi ultrapassado. */
    public static function hit(string $name, int $max, int $seconds): bool
    {
        $bucket = hash('sha256', $name);
        DB::q(
            'INSERT INTO rate_limits (bucket, hits, expires_at) VALUES (?, 1, DATE_ADD(NOW(), INTERVAL ? SECOND))
             ON DUPLICATE KEY UPDATE
               hits = IF(expires_at < NOW(), 1, hits + 1),
               expires_at = IF(expires_at < NOW(), VALUES(expires_at), expires_at)',
            [$bucket, $seconds]
        );
        return (int) DB::val('SELECT hits FROM rate_limits WHERE bucket = ?', [$bucket]) <= $max;
    }

    public static function clear(string $name): void
    {
        DB::q('DELETE FROM rate_limits WHERE bucket = ?', [hash('sha256', $name)]);
    }
}
