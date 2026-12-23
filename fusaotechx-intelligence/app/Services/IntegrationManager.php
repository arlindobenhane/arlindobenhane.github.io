<?php
declare(strict_types=1);

namespace App\Services;

use App\Core\{Crypto, DB};

/** Credenciais (cifradas), limites diários e teste de ligação das integrações. */
final class IntegrationManager
{
    private static array $cache = [];

    public static function row(string $slug): ?array
    {
        return self::$cache[$slug] ??= DB::one('SELECT * FROM integrations WHERE slug = ?', [$slug]);
    }

    public static function forget(): void
    {
        self::$cache = [];
    }

    /** @return array<string,string> */
    public static function credentials(string $slug): array
    {
        $row = self::row($slug);
        if (!$row || !$row['credentials']) {
            return [];
        }
        return json_decode(Crypto::decrypt($row['credentials']) ?? '', true) ?: [];
    }

    public static function isConfigured(string $slug): bool
    {
        $row = self::row($slug);
        if ($row && !$row['enabled']) {
            return false;
        }
        $have = self::credentials($slug);
        foreach (config("integrations.$slug.fields", []) as $name => $f) {
            if (empty($f['optional']) && ($have[$name] ?? '') === '') {
                return false;
            }
        }
        return true;
    }

    /** Devolve as credenciais ou lança API NOT CONFIGURED. */
    public static function require(string $slug): array
    {
        if (!self::isConfigured($slug)) {
            $name = config("integrations.$slug.name", $slug);
            throw new SourceException(SourceException::NOT_CONFIGURED, "$name: configure a chave em Integrações para ativar esta fonte.");
        }
        return self::credentials($slug);
    }

    public static function consume(string $slug): void
    {
        $limit = self::row($slug)['daily_limit'] ?? config("integrations.$slug.daily_limit");
        DB::q(
            'INSERT INTO integrations (slug, used_today, usage_date) VALUES (?, 1, CURDATE())
             ON DUPLICATE KEY UPDATE used_today = IF(usage_date = CURDATE(), used_today + 1, 1), usage_date = CURDATE()',
            [$slug]
        );
        if ($limit && (int) DB::val('SELECT used_today FROM integrations WHERE slug = ?', [$slug]) > (int) $limit) {
            DB::q('UPDATE integrations SET used_today = used_today - 1 WHERE slug = ?', [$slug]);
            throw new SourceException(SourceException::LIMIT, "Limite diário definido para $slug atingido ($limit consultas).");
        }
    }

    /** Campos vazios mantêm o valor guardado, porque a interface nunca mostra as chaves. */
    public static function save(string $slug, array $input, bool $enabled, ?int $limit): void
    {
        $values = self::credentials($slug);
        foreach (array_keys(config("integrations.$slug.fields", [])) as $name) {
            $v = trim((string) ($input[$name] ?? ''));
            if ($v !== '') {
                $values[$name] = $v;
            }
        }
        $enc = $values ? Crypto::encrypt(to_json($values)) : null;
        DB::q(
            'INSERT INTO integrations (slug, enabled, credentials, daily_limit) VALUES (?, ?, ?, ?)
             ON DUPLICATE KEY UPDATE enabled = VALUES(enabled), credentials = VALUES(credentials), daily_limit = VALUES(daily_limit)',
            [$slug, (int) $enabled, $enc, $limit]
        );
        self::forget();
    }

    public static function clear(string $slug): void
    {
        DB::q('UPDATE integrations SET credentials = NULL, last_test_at = NULL, last_test_ok = NULL, last_test_message = NULL WHERE slug = ?', [$slug]);
        self::forget();
    }

    /** Pedido real à API; o resultado fica guardado. */
    public static function test(string $slug): array
    {
        $ok = false;
        try {
            $cred = self::require($slug);
            $message = config("integrations.$slug.test")($cred, new SourceClient());
            $ok = true;
        } catch (SourceException $e) {
            $message = outcome_label($e->outcome) . ' — ' . $e->getMessage();
        }
        DB::q(
            'INSERT INTO integrations (slug, last_test_at, last_test_ok, last_test_message) VALUES (?, NOW(), ?, ?)
             ON DUPLICATE KEY UPDATE last_test_at = NOW(), last_test_ok = VALUES(last_test_ok), last_test_message = VALUES(last_test_message)',
            [$slug, (int) $ok, mb_substr($message, 0, 255)]
        );
        return ['ok' => $ok, 'message' => $message];
    }
}
