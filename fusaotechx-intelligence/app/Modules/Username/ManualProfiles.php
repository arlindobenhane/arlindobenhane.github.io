<?php
declare(strict_types=1);

namespace App\Modules\Username;

use App\Engines\{CollectContext, Collector};
use App\Services\SourceException;

/** Plataformas sem API pública gratuita: a verificação é feita pelo investigador. */
final class ManualProfiles extends Collector
{
    public function slug(): string { return 'username.manual'; }
    public function module(): string { return 'username'; }
    public function source(): string { return 'Verificação manual'; }

    public function collect(CollectContext $c): void
    {
        $u = rawurlencode($c->value);
        $links = ['Instagram' => "https://www.instagram.com/$u/", 'X' => "https://x.com/$u", 'Facebook' => "https://www.facebook.com/$u", 'LinkedIn' => "https://www.linkedin.com/in/$u", 'Telegram' => "https://t.me/$u", 'Snapchat' => "https://www.snapchat.com/add/$u", 'Twitch' => "https://www.twitch.tv/$u"];
        $c->finding(['title' => 'Perfis a verificar manualmente', 'category' => 'manual', 'assertion' => 'unverified',
            'description' => 'Estas plataformas não oferecem consulta pública gratuita por API e proíbem recolha automática. Os endereços foram construídos a partir do username: a existência do perfil não foi verificada.',
            'data' => ['ligacoes' => $links]]);
        $c->outcome = SourceException::MANUAL;
        $c->message = count($links) . ' endereços para abrir no browser.';
    }
}
