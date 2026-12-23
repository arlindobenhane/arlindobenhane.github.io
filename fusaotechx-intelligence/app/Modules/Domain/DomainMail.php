<?php
declare(strict_types=1);

namespace App\Modules\Domain;

use App\Engines\{CollectContext, Collector};

/** SPF, DMARC, DKIM e MX. Serve domínios (domain.mail) e emails (email.auth). */
final class DomainMail extends Collector
{
    private const SELECTORS = ['default', 'google', 'selector1', 'selector2', 'k1', 'k2', 's1', 's2', 'mail', 'dkim', 'hostingermail-a', 'hostingermail-b', 'hostingermail-c', 'zoho', 'protonmail', 'fm1', 'mandrill', 'sendgrid', 'x'];
    private const PROVIDERS = ['google' => 'Google Workspace / Gmail', 'outlook.com' => 'Microsoft 365', 'hostinger' => 'Hostinger Mail', 'titan.email' => 'Titan', 'zoho' => 'Zoho Mail', 'protonmail' => 'Proton Mail', 'mimecast' => 'Mimecast', 'pphosted' => 'Proofpoint', 'yahoodns' => 'Yahoo', 'icloud' => 'iCloud Mail', 'secureserver' => 'GoDaddy', 'messagingengine' => 'Fastmail', 'yandex' => 'Yandex', 'barracuda' => 'Barracuda', 'improvmx' => 'ImprovMX', 'cloudflare' => 'Cloudflare Email Routing', 'migadu' => 'Migadu', 'amazonaws' => 'Amazon SES'];

    public function __construct(private bool $forEmail)
    {
    }

    public function slug(): string { return $this->forEmail ? 'email.auth' : 'domain.mail'; }
    public function module(): string { return $this->forEmail ? 'email' : 'domain'; }
    public function source(): string { return 'DNS (MX, SPF, DKIM, DMARC)'; }

    public function collect(CollectContext $c): void
    {
        $d = $this->forEmail ? substr(strrchr($c->value, '@'), 1) : $c->value;
        $mx = $c->dns->query($d, 'MX');
        $spf = array_values(array_filter($c->dns->query($d, 'TXT'), static fn ($t) => stripos($t, 'v=spf1') === 0));
        $dmarc = array_values(array_filter($c->dns->query("_dmarc.$d", 'TXT'), static fn ($t) => stripos($t, 'v=DMARC1') === 0));
        $dkim = [];
        foreach (self::SELECTORS as $s) {
            foreach ($c->dns->query("$s._domainkey.$d", 'TXT') as $t) {
                if (stripos($t, 'p=') !== false && !preg_match('/p=\s*(;|$)/i', $t)) {
                    $dkim[] = $s;
                    break;
                }
            }
        }
        $provider = null;
        foreach (self::PROVIDERS as $needle => $name) {
            if (stripos(implode(' ', $mx), $needle) !== false) {
                $provider = $name;
                break;
            }
        }
        $policy = $dmarc && preg_match('/\bp\s*=\s*(none|quarantine|reject)/i', $dmarc[0], $m) ? strtolower($m[1]) : null;
        $all = $spf && preg_match('/([+?~-]?)all\b/i', $spf[0], $m) ? ($m[1] ?: '+') . 'all' : null;

        $c->finding(['title' => "Configuração de correio de $d", 'category' => 'email', 'assertion' => 'fact', 'source' => $c->dns->source,
            'description' => 'MX: ' . ($mx ? implode(' | ', $mx) : 'nenhum') . "\nFornecedor: " . ($provider ?? 'não reconhecido')
                . "\nSPF: " . ($spf[0] ?? 'ausente') . "\nDMARC: " . ($dmarc[0] ?? 'ausente')
                . "\nDKIM: " . ($dkim ? 'encontrado (seletores: ' . implode(', ', $dkim) . ')' : 'não encontrado nos seletores comuns testados; pode existir com outro nome'),
            'data' => ['mx' => $mx, 'fornecedor' => $provider, 'spf' => $spf, 'dmarc' => $dmarc, 'dmarc_politica' => $policy, 'dkim_seletores' => $dkim]]);

        $weak = [];
        if (!$mx) {
            $c->finding(['title' => "$d não recebe correio", 'category' => 'alerta', 'assertion' => 'fact', 'severity' => $this->forEmail ? 'medium' : 'none', 'source' => $c->dns->source,
                'description' => 'Não existe registo MX.' . ($this->forEmail ? ' O endereço indicado provavelmente não está operacional.' : '')]);
        }
        if (!$spf) {
            $weak[] = 'não há SPF';
        } elseif (count($spf) > 1) {
            $weak[] = 'há mais de um registo SPF, o que invalida a verificação';
        } elseif (in_array($all, ['+all', '?all'], true)) {
            $weak[] = "o SPF termina em $all e autoriza qualquer servidor";
        }
        if (!$policy) {
            $weak[] = 'não há DMARC';
        } elseif ($policy === 'none') {
            $weak[] = 'o DMARC está em modo de observação (p=none)';
        }
        if ($weak) {
            $c->finding(['title' => "$d é vulnerável a falsificação de remetente", 'category' => 'alerta', 'assertion' => 'indication', 'severity' => $policy === null && !$spf ? 'medium' : 'low', 'source' => $c->dns->source,
                'description' => ucfirst(implode('; ', $weak)) . '. Um email que aparente vir deste domínio pode não ser autêntico.', 'data' => ['problemas' => $weak]]);
        }
        if ($this->forEmail) {
            $c->relate($c->self(), $c->entity('domain', $d), 'pertence ao domínio', "O endereço {$c->value} usa o domínio $d.");
            $c->discover('domain', $d, "Domínio do email {$c->value}");
        }
    }
}
