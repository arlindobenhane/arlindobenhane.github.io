<?php
declare(strict_types=1);

namespace App\Modules\Phone;

use App\Engines\{CollectContext, Collector};
use libphonenumber\{PhoneNumberFormat as F, PhoneNumberToCarrierMapper, PhoneNumberToTimeZonesMapper, PhoneNumberType as T, PhoneNumberUtil};
use libphonenumber\geocoding\PhoneNumberOfflineGeocoder;

final class PhoneParse extends Collector
{
    public function slug(): string { return 'phone.parse'; }
    public function module(): string { return 'phone'; }
    public function source(): string { return 'libphonenumber (planos nacionais de numeração)'; }

    public function collect(CollectContext $c): void
    {
        $u = PhoneNumberUtil::getInstance();
        $n = $u->parse($c->value);
        $valid = $u->isValidNumber($n);
        $region = $u->getRegionCodeForNumber($n);
        $country = $region ? (class_exists(\Locale::class) ? \Locale::getDisplayRegion("-$region", 'pt') : $region) : null;
        $type = [T::MOBILE => 'móvel', T::FIXED_LINE => 'fixo', T::FIXED_LINE_OR_MOBILE => 'fixo ou móvel', T::VOIP => 'VoIP', T::TOLL_FREE => 'gratuito', T::PREMIUM_RATE => 'valor acrescentado', T::SHARED_COST => 'custo partilhado', T::UAN => 'empresarial (UAN)'][$u->getNumberType($n)] ?? 'desconhecido';
        $carrier = PhoneNumberToCarrierMapper::getInstance()->getNameForNumber($n, 'en');
        $area = PhoneNumberOfflineGeocoder::getInstance()->getDescriptionForNumber($n, 'pt');
        $tz = PhoneNumberToTimeZonesMapper::getInstance()->getTimeZonesForNumber($n);
        $c->finding(['title' => $u->format($n, F::INTERNATIONAL), 'category' => 'validacao', 'assertion' => 'fact',
            'description' => 'Formato: ' . ($valid ? 'válido' : 'possível, mas fora dos intervalos atribuídos') . "\nPaís do indicativo: " . ($country ?? '—') . " (+{$n->getCountryCode()})\nRegião da numeração: " . ($area ?: '—') . "\nTipo: $type\nOperadora original: " . ($carrier ?: 'não disponível') . "\nFuso horário: " . implode(', ', $tz)
                . "\nA operadora é a que recebeu o bloco: com portabilidade, a atual pode ser outra. Estes dados descrevem o número, não onde está o titular.",
            'data' => ['e164' => $c->value, 'nacional' => $u->format($n, F::NATIONAL), 'valido' => $valid, 'pais' => $country, 'regiao_iso' => $region, 'tipo' => $type, 'operadora_original' => $carrier]]);
        if (!$valid) {
            $c->finding(['title' => 'Número fora dos intervalos atribuídos', 'category' => 'alerta', 'assertion' => 'indication', 'severity' => 'low', 'description' => 'Pode ter sido mal transcrito, estar desatualizado ou ser um identificador falsificado.']);
        }
        if (in_array($type, ['VoIP', 'valor acrescentado'], true)) {
            $c->finding(['title' => "Número $type", 'category' => 'alerta', 'assertion' => 'fact', 'severity' => 'low', 'description' => 'Tipo de numeração frequente em esquemas de burla, embora também tenha usos legítimos.']);
        }
        $c->self(['pais' => $country, 'operadora_original' => $carrier]);
    }
}
