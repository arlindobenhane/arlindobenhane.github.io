<?php
declare(strict_types=1);

namespace App\Modules\Email;

use App\Engines\{CollectContext, Collector, Rules};
use App\Services\SourceException;

final class EmailLookups extends Collector
{
    public const VARIANTS = ['syntax' => 'Análise local', 'gravatar' => 'Gravatar', 'exposure' => 'XposedOrNot'];

    public function __construct(private string $variant)
    {
    }

    public function slug(): string { return 'email.' . $this->variant; }
    public function module(): string { return 'email'; }
    public function source(): string { return self::VARIANTS[$this->variant]; }

    public function collect(CollectContext $c): void
    {
        [$local, $domain] = [strstr($c->value, '@', true), substr(strrchr($c->value, '@'), 1)];
        $this->{$this->variant}($c, $c->value, $local, $domain);
    }

    private function syntax(CollectContext $c, string $email, string $local, string $domain): void
    {
        $free = Rules::isFreeMail($domain);
        $temp = in_array($domain, config('rules.disposable_mail'), true);
        $role = in_array($local, ['info', 'geral', 'admin', 'contacto', 'contato', 'contact', 'suporte', 'support', 'vendas', 'sales', 'noreply', 'no-reply', 'rh', 'hr', 'marketing', 'webmaster', 'postmaster', 'abuse', 'secretaria'], true);
        $tag = str_contains($local, '+');
        $c->finding(['title' => 'Endereço com sintaxe válida', 'category' => 'validacao', 'assertion' => 'fact',
            'description' => "Parte local: $local\nDomínio: $domain\nTipo: " . ($temp ? 'serviço temporário' : ($free ? 'fornecedor público' : 'domínio próprio')) . ($role ? "\nEndereço funcional (não pessoal)" : '') . ($tag ? "\nContém etiqueta \"+\": o endereço base é " . strstr($local, '+', true) . "@$domain" : '')
                . "\nA existência da caixa de correio não é testada, para não interagir com o servidor do titular.",
            'data' => ['local' => $local, 'dominio' => $domain, 'publico' => $free, 'temporario' => $temp, 'funcional' => $role]]);
        if ($temp) {
            $c->finding(['title' => 'Serviço de email temporário', 'category' => 'alerta', 'assertion' => 'fact', 'severity' => 'medium', 'description' => "$domain fornece caixas descartáveis, normalmente anónimas."]);
        }
    }

    private function gravatar(CollectContext $c, string $email): void
    {
        $hash = hash('sha256', $email);
        $r = $c->http->json("https://api.gravatar.com/v3/profiles/$hash", ['ttl' => 86400]);
        $url = safe_link($r['profile_url'] ?? '') ?? "https://gravatar.com/$hash";
        $accounts = array_filter(array_map(static fn ($a) => $a['url'] ?? null, $r['verified_accounts'] ?? []));
        $c->finding(['title' => 'Perfil público Gravatar: ' . ($r['display_name'] ?? 'sem nome'), 'category' => 'perfil', 'assertion' => 'fact', 'url' => $url, 'image' => $r['avatar_url'] ?? null, 'match' => 'Email idêntico',
            'description' => trim(implode("\n", array_filter([$r['job_title'] ?? '', $r['company'] ?? '', $r['location'] ?? '', $r['description'] ?? '', $accounts ? 'Contas verificadas pelo titular: ' . implode(', ', $accounts) : '']))),
            'data' => ['nome' => $r['display_name'] ?? null, 'contas' => array_values($accounts)]]);
        $p = $c->entity('profile', $url, ['plataforma' => 'Gravatar']);
        $c->relate($c->self(), $p, 'tem perfil', 'O perfil Gravatar está associado ao hash deste endereço de email.', $url);
        foreach (array_slice($accounts, 0, 10) as $a) {
            $c->relate($p, $c->entity('profile', $a), 'conta verificada', 'O titular do perfil Gravatar verificou esta conta.', $url);
        }
    }

    private function exposure(CollectContext $c, string $email): void
    {
        $url = 'https://api.xposedornot.com/v1/check-email/' . rawurlencode($email);
        $r = $c->http->json($url, ['ttl' => 86400]);
        $names = [];
        $list = (array) ($r['breaches'] ?? []);
        array_walk_recursive($list, static function ($v) use (&$names) {
            if (is_string($v)) {
                $names[] = $v;
            }
        });
        if (!$names) {
            $c->none('Sem exposições conhecidas nesta base.');
            return;
        }
        $c->finding(['title' => 'Presente em ' . count($names) . ' fugas de dados conhecidas', 'category' => 'exposicao', 'assertion' => 'indication', 'severity' => 'medium', 'url' => 'https://xposedornot.com/',
            'description' => implode(', ', $names) . "\nIndica que o endereço constava nos dados expostos desses serviços. Não são recolhidas palavras-passe.", 'data' => ['fugas' => $names]]);
        foreach (array_slice($names, 0, 12) as $n) {
            $c->relate($c->self(), $c->entity('threat', "Fuga: $n"), 'exposto em', "A XposedOrNot regista este endereço na fuga $n.", 'https://xposedornot.com/', 'indication');
        }
    }
}
