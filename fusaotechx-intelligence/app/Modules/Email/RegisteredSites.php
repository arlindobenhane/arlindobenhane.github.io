<?php
declare(strict_types=1);

namespace App\Modules\Email;

use App\Engines\{CollectContext, Collector};
use App\Services\HttpResult;

/** Sites onde o email já tem conta. Técnica do Holehe (GPL-3.0), programada de raiz; ver config/email_sites.php. */
final class RegisteredSites extends Collector
{
    public function slug(): string { return 'email.sites'; }
    public function module(): string { return 'email'; }
    public function source(): string { return 'Holehe: contas criadas com o email'; }

    public function collect(CollectContext $c): void
    {
        $sites = config('email_sites');
        $res = $this->check($c, $sites, $c->value);
        $yes = array_keys($res, true, true);
        // Contraprova: um email inventado no mesmo domínio. Se o site também o der como registado, a resposta não vale.
        if ($yes) {
            $fake = $this->check($c, array_intersect_key($sites, array_flip($yes)), 'zq' . bin2hex(random_bytes(7)) . strrchr($c->value, '@'));
            foreach ($yes as $k) {
                $res[$k] = $fake[$k] === true ? null : true;
            }
        }
        $by = [];
        $n = 0;
        foreach (array_keys($res, true, true) as $k) {
            $by[$sites[$k]['c']][] = $sites[$k]['n'];
            $n++;
        }
        $no = count(array_keys($res, false, true));
        $mute = [];
        foreach (array_keys($res, null, true) as $k) {
            $mute[] = $sites[$k]['n'];
        }
        $sum = count($sites) . ' sites consultados: ' . $n . " com conta, $no sem conta, " . count($mute) . ' sem resposta conclusiva.';
        if (!$n) {
            $c->none($sum);
            return;
        }
        ksort($by);
        $lines = [];
        foreach ($by as $cat => $names) {
            $lines[] = "$cat: " . implode(', ', $names);
        }
        $c->finding(['title' => 'Email com conta em ' . plural($n, 'site', 'sites'), 'category' => 'contas', 'assertion' => 'indication', 'match' => 'Email idêntico',
            'description' => implode("\n", $lines) . "\nCada site confirmou que o email já está registado. Isto não mostra o nome nem o perfil, e a conta pode ter sido criada por outra pessoa. Não foi enviada nenhuma mensagem ao titular.\nSem resposta conclusiva: " . ($mute ? implode(', ', $mute) : 'nenhum'),
            'data' => ['sites' => $by, 'inconclusivos' => $mute]]);
        $c->message = $sum;
    }

    /** @return array<int,bool|null> */
    private function check(CollectContext $c, array $sites, string $email): array
    {
        $pre = [];
        foreach ($sites as $k => $s) {
            if (isset($s['pre'])) {
                $pre[$k] = [$s['pre'], ['Accept' => 'text/html', 'Accept-Language' => 'en']];
            }
        }
        $page = $pre ? $c->http->multi($pre, 9, 1_500_000) : [];
        $out = array_fill_keys(array_keys($sites), null);
        $req = [];
        foreach ($sites as $k => $s) {
            $token = '';
            $cookies = $page[$k]?->headers['cookies'] ?? '';
            if (isset($s['tok'])) {
                $ok = preg_match('~' . $s['tok'] . '~', $page[$k]->body ?? '', $m);
                if (!$ok) {
                    continue;
                }
                $token = html_entity_decode($m[1]);
            }
            $root = 'https://' . parse_url($s['pre'] ?? $s['u'], PHP_URL_HOST);
            $h = ($s['h'] ?? []) + ['Accept' => 'application/json, text/plain, */*', 'Accept-Language' => 'en', 'Origin' => $root, 'Referer' => $s['pre'] ?? "$root/", 'X-Requested-With' => 'XMLHttpRequest'];
            if ($cookies !== '') {
                $h['Cookie'] = $cookies;
            }
            if (isset($s['th'])) {
                $h[$s['th']] = $token;
            }
            $body = null;
            if ($data = $s['json'] ?? $s['form'] ?? null) {
                array_walk_recursive($data, static function (&$v) use ($email, $token) { $v = strtr($v, ['{email}' => $email, '{token}' => $token]); });
                $body = isset($s['json']) ? json_encode($data, JSON_UNESCAPED_SLASHES) : http_build_query($data);
                $h += ['Content-Type' => isset($s['json']) ? 'application/json' : 'application/x-www-form-urlencoded; charset=UTF-8'];
            }
            $req[$k] = [str_replace('{email}', rawurlencode($email), $s['u']), $h, $body];
        }
        foreach ($c->http->multi($req, 10) as $k => $r) {
            $out[$k] = $r ? self::verdict($sites[$k], $r) : null;
        }
        return $out;
    }

    public static function verdict(array $s, HttpResult $r): ?bool
    {
        if (in_array($r->status, [401, 403, 429], true) || $r->status >= 500 || preg_match('/just a moment\.\.\.|cf-challenge|captcha-delivery|verify you are human/i', substr($r->body, 0, 6000))) {
            return null;
        }
        $t = $r->status . "\n" . ltrim($r->body);
        return preg_match('~' . $s['sim'] . '~i', $t) ? true : (preg_match('~' . $s['nao'] . '~i', $t) ? false : null);
    }
}
