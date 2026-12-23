<?php
declare(strict_types=1);

namespace App\Services;

use App\Core\DB;

final class Settings
{
    public const DEFAULTS = [
        'org_name' => 'FusãoTechX Mz',
        'default_region' => 'MZ',
        'max_depth' => '2',
        'max_pivots' => '8',
        'retention_days' => '365',
        'backup_keep' => '7',
        'report_footer' => 'Documento confidencial. Distribuição restrita aos destinatários autorizados.',
    ];
    private static ?array $values = null;

    public static function get(string $name): string
    {
        self::$values ??= array_column(DB::all('SELECT name, value FROM settings'), 'value', 'name');
        return (string) (self::$values[$name] ?? self::DEFAULTS[$name] ?? '');
    }

    public static function set(string $name, string $value): void
    {
        DB::q('REPLACE INTO settings (name, value) VALUES (?, ?)', [$name, $value]);
        self::$values = null;
    }
}
