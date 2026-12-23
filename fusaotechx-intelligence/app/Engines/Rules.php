<?php
declare(strict_types=1);

namespace App\Engines;

use App\Services\{IndicatorParser, NetGuard};

/** Avalia config/rules.php. */
final class Rules
{
    /** @return array<string,int> coletor => prioridade */
    public static function plan(string $type, string $value, int $depth = 0): array
    {
        $plan = [];
        foreach (self::matching($type, $value, $depth) as $rule) {
            foreach ($rule['run'] as $slug) {
                $plan[$slug] ??= $rule['priority'];
            }
        }
        return $plan;
    }

    /** @return array regras aplicáveis, com a justificação mostrada no plano */
    public static function matching(string $type, string $value, int $depth = 0): array
    {
        return array_values(array_filter(
            config('rules.rules'),
            static fn ($r) => in_array($type, (array) $r['for'], true)
                && ($depth === 0 || !empty($r['on_pivot']))
                && (!isset($r['if']) || $r['if']($value))
        ));
    }

    public static function canPivot(string $type, string $value): bool
    {
        if (!config("indicators.$type.pivot", false)) {
            return false;
        }
        if ($type === 'ip') {
            return NetGuard::isPublicIp($value);
        }
        $host = $type === 'url' ? (string) parse_url($value, PHP_URL_HOST) : $value;
        return !self::isSharedPlatform($host);
    }

    /** Domínios de terceiros cuja análise nada diz sobre o alvo. */
    public static function isSharedPlatform(string $domain): bool
    {
        return in_array(IndicatorParser::registrable($domain), config('rules.shared_platforms'), true) || self::isFreeMail($domain);
    }

    public static function isFreeMail(string $domain): bool
    {
        return in_array($domain, config('rules.free_mail'), true);
    }
}
