<?php
declare(strict_types=1);

namespace App\Modules\Tools;

use App\Engines\{CollectContext, Collector};
use App\Services\IntegrationManager;

/** Autoria pública de código no GitHub, pela API oficial (método do gitrecon). */
final class GithubTrail extends Collector
{
    public function __construct(private bool $byEmail)
    {
    }

    public function slug(): string { return $this->byEmail ? 'email.github' : 'username.commits'; }
    public function module(): string { return $this->byEmail ? 'email' : 'username'; }
    public function source(): string { return 'GitHub: autoria de código'; }

    public function collect(CollectContext $c): void
    {
        $q = $this->byEmail ? 'author-email:' . $c->value : 'author:' . $c->value;
        $h = ['Accept' => 'application/vnd.github+json'];
        $o = ['ttl' => 43200, 'accept' => [422]];
        if (IntegrationManager::isConfigured('github')) {
            $h['Authorization'] = 'Bearer ' . (IntegrationManager::require('github')['token'] ?? '');
            $o['integration'] = 'github';
        }
        $r = $c->http->json('https://api.github.com/search/commits?per_page=100&sort=author-date&order=desc&q=' . rawurlencode($q), $o + ['headers' => $h]);
        $items = $r['items'] ?? [];
        if (!$items) {
            $c->none('Sem código público com esta autoria.');
            return;
        }
        $mails = $names = $logins = $repos = [];
        $dates = [];
        foreach ($items as $i) {
            $a = $i['commit']['author'] ?? [];
            $m = strtolower((string) ($a['email'] ?? ''));
            if ($m !== '' && !str_ends_with($m, 'noreply.github.com') && filter_var($m, FILTER_VALIDATE_EMAIL)) {
                $mails[$m] = ($mails[$m] ?? 0) + 1;
            }
            if (!empty($a['name'])) {
                $names[$a['name']] = ($names[$a['name']] ?? 0) + 1;
            }
            if (!empty($i['author']['login']) && $i['author']['login'] !== 'invalid-email-address') {
                $logins[$i['author']['login']] = ($logins[$i['author']['login']] ?? 0) + 1;
            }
            $repos[$i['repository']['full_name'] ?? '—'] = ($repos[$i['repository']['full_name'] ?? '—'] ?? 0) + 1;
            $dates[] = substr((string) ($a['date'] ?? ''), 0, 10);
        }
        arsort($mails); arsort($names); arsort($repos); arsort($logins);
        sort($dates);
        $url = 'https://github.com/search?type=commits&q=' . rawurlencode($q);
        $list = static fn (array $x, int $n) => implode(', ', array_map(static fn ($k, $v) => "$k ($v)", array_slice(array_keys($x), 0, $n), array_slice($x, 0, $n)));
        $lines = ['Contribuições públicas encontradas: ' . (int) $r['total_count'], 'Entre ' . fmt_date($dates[0], 'd/m/Y') . ' e ' . fmt_date(end($dates), 'd/m/Y') . ' na amostra de ' . count($items),
            'Nomes usados na assinatura: ' . $list($names, 5), 'Repositórios: ' . $list($repos, 8)];
        if ($this->byEmail) {
            $lines[] = 'Contas GitHub: ' . ($logins ? $list($logins, 5) : 'nenhuma associada');
        } else {
            $lines[] = 'Emails de assinatura: ' . ($mails ? $list($mails, 5) : 'ocultados pelo autor');
        }
        $c->finding(['title' => $this->byEmail ? 'Este email assina código público no GitHub' : 'Código público assinado por esta conta GitHub', 'category' => 'autoria', 'assertion' => 'indication', 'url' => $url, 'match' => $this->byEmail ? 'Email idêntico' : 'Conta GitHub idêntica',
            'description' => implode("\n", $lines) . "\nA assinatura é escolhida por quem programa e pode ser falsificada: é um indício, não uma prova.",
            'data' => ['total' => $r['total_count'], 'nomes' => $names, 'contas' => $logins, 'emails' => $this->byEmail ? null : $mails, 'repositorios' => array_slice($repos, 0, 20, true)]]);
        foreach (array_slice(array_keys($this->byEmail ? $logins : []), 0, 3) as $l) {
            $c->relate($c->self(), $c->entity('profile', "https://github.com/$l", ['plataforma' => 'GitHub']), 'assina código como', "O GitHub associa contribuições assinadas com este email à conta $l.", $url, 'indication');
        }
        foreach (array_slice(array_keys($this->byEmail ? [] : $mails), 0, 3) as $m) {
            $c->relate($c->self(), $c->entity('email', $m), 'assina código com', "Contribuições públicas desta conta GitHub usam o email $m.", $url, 'indication');
        }
    }
}
