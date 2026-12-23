<?php
declare(strict_types=1);

namespace App\Core;

/** AES-256-GCM para credenciais e HMAC para ligações assinadas. A chave está só no .env. */
final class Crypto
{
    private static function key(string $purpose): string
    {
        $key = base64_decode((string) config('app.key'), true);
        if ($key === false || strlen($key) !== 32) {
            throw new \RuntimeException('APP_KEY em falta ou inválida no ficheiro .env.');
        }
        return hash_hmac('sha256', $purpose, $key, true);
    }

    public static function encrypt(string $plain): string
    {
        $iv = random_bytes(12);
        $cipher = openssl_encrypt($plain, 'aes-256-gcm', self::key('credentials'), OPENSSL_RAW_DATA, $iv, $tag);
        return base64_encode($iv . $tag . $cipher);
    }

    public static function decrypt(string $payload): ?string
    {
        $raw = base64_decode($payload, true);
        if ($raw === false || strlen($raw) < 29) {
            return null;
        }
        $plain = openssl_decrypt(substr($raw, 28), 'aes-256-gcm', self::key('credentials'), OPENSSL_RAW_DATA, substr($raw, 0, 12), substr($raw, 12, 16));
        return $plain === false ? null : $plain;
    }

    public static function sign(string $data): string
    {
        return hash_hmac('sha256', $data, self::key('links'));
    }
}
