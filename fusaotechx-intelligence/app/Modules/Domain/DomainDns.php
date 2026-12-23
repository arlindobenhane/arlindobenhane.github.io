<?php
declare(strict_types=1);

namespace App\Modules\Domain;

use App\Engines\{CollectContext, Collector};
use App\Services\SourceException;

final class DomainDns extends Collector
{
    public function slug(): string { return 'domain.dns'; }
    public function module(): string { return 'domain'; }
    public function source(): string { return 'DNS'; }

    public function collect(CollectContext $c): void
    {
        $d = $c->value;
        $records = [];
        $errors = 0;
        foreach (['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA', 'CAA'] as $t) {
            try {
                if ($r = $c->dns->query($d, $t)) {
                    $records[$t] = $r;
                }
            } catch (SourceException $e) {
                if (++$errors >= 3) {
                    throw $e;
                }
            }
        }
        if (!$records) {
            $c->none("O domínio $d não tem registos DNS: pode não existir ou estar inativo.");
            return;
        }
        $c->finding([
            'title' => "Registos DNS de $d", 'category' => 'dns', 'assertion' => 'fact', 'source' => $c->dns->source,
            'description' => implode("\n", array_map(static fn ($t, $r) => "$t: " . implode(' | ', $r), array_keys($records), $records)),
            'data' => $records,
        ]);
        $self = $c->self();
        foreach (array_merge($records['A'] ?? [], $records['AAAA'] ?? []) as $i => $ip) {
            $c->relate($self, $c->entity('ip', $ip), 'resolve para', "O registo DNS " . (str_contains($ip, ':') ? 'AAAA' : 'A') . " de $d aponta para $ip.", null, 'fact', $c->dns->source);
            if ($i < 2) {
                $c->discover('ip', $ip, "Endereço para onde $d resolve");
            }
        }
        foreach (array_slice($records['NS'] ?? [], 0, 4) as $ns) {
            $c->relate($self, $c->entity('domain', strtolower($ns)), 'servidor DNS', "$ns é servidor de nomes autoritativo de $d.", null, 'fact', $c->dns->source);
        }
        foreach (array_slice($records['MX'] ?? [], 0, 3) as $mx) {
            $host = strtolower(trim((string) preg_replace('/^\d+\s+/', '', $mx)));
            if ($host !== '' && $host !== '.') {
                $c->relate($self, $c->entity('domain', $host), 'servidor de email', "O registo MX de $d entrega o correio em $host.", null, 'fact', $c->dns->source);
            }
        }
        $services = ['google-site-verification' => 'Google Search Console', 'MS=' => 'Microsoft 365', 'facebook-domain-verification' => 'Meta Business', 'apple-domain-verification' => 'Apple', 'atlassian-domain-verification' => 'Atlassian', 'stripe-verification' => 'Stripe', 'hostinger' => 'Hostinger', 'zoho-verification' => 'Zoho', 'docusign' => 'DocuSign', 'openai-domain-verification' => 'OpenAI'];
        $found = [];
        foreach ($records['TXT'] ?? [] as $txt) {
            foreach ($services as $needle => $name) {
                if (stripos($txt, $needle) !== false) {
                    $found[$name] = true;
                }
            }
        }
        if ($found) {
            $c->finding(['title' => 'Serviços associados por registo TXT', 'category' => 'tecnologia', 'assertion' => 'indication', 'source' => $c->dns->source,
                'description' => 'Foram publicados registos de verificação ou configuração de: ' . implode(', ', array_keys($found)) . '. Indicam que o serviço foi configurado em algum momento, não que esteja ativo.', 'data' => ['servicos' => array_keys($found)]]);
        }
    }
}
