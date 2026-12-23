<?php
declare(strict_types=1);

namespace App\Modules\Tools;

use App\Engines\{CollectContext, Collector};
use App\Services\SourceException;
use libphonenumber\{PhoneNumberFormat as F, PhoneNumberUtil};

/** Email e telefone: chaves PGP e infostealers (fontes do SpiderFoot e Subfinder), formatos e pesquisas do PhoneInfoga, consultas avançadas. */
final class ContactTools extends Collector
{
    public const VARIANTS = ['pgp' => 'Chaves PGP públicas', 'infostealer' => 'Hudson Rock: computadores infetados', 'phone' => 'PhoneInfoga: pesquisas do número', 'dorks' => 'Consultas avançadas'];

    public function __construct(private string $variant)
    {
    }

    public function slug(): string { return 'contact.' . $this->variant; }
    public function module(): string { return ['phone' => 'phone', 'dorks' => 'name'][$this->variant] ?? 'email'; }
    public function source(): string { return self::VARIANTS[$this->variant]; }

    public function collect(CollectContext $c): void
    {
        $this->{$this->variant}($c, $c->value);
    }

    private function pgp(CollectContext $c, string $email): void
    {
        $url = 'https://keyserver.ubuntu.com/pks/lookup?options=mr&op=index&exact=on&search=' . rawurlencode($email);
        $t = $c->http->get($url, ['ttl' => 86400])->body;
        $ids = $keys = [];
        $date = null;
        foreach (preg_split('/\R/', $t) as $l) {
            $f = explode(':', $l);
            if ($f[0] === 'pub') {
                $keys[$f[1]] = $date = isset($f[4]) && ctype_digit($f[4]) ? date('Y-m-d', (int) $f[4]) : null;
            } elseif ($f[0] === 'uid') {
                $ids[rawurldecode($f[1])] = true;
            }
        }
        if (!$keys || !array_filter(array_keys($ids), static fn ($i) => stripos($i, $email) !== false)) {
            $c->none('Não há chave PGP pública com este email.');
            return;
        }
        $others = [];
        foreach (array_keys($ids) as $i) {
            if (preg_match('/<([^>]+@[^>]+)>/', $i, $m) && strcasecmp($m[1], $email) !== 0) {
                $others[strtolower($m[1])] = true;
            }
        }
        $web = 'https://keyserver.ubuntu.com/pks/lookup?op=index&search=' . rawurlencode($email);
        $c->finding(['title' => 'Email com chave de cifra pública (PGP)', 'category' => 'perfil', 'assertion' => 'indication', 'url' => $web, 'match' => 'Email idêntico',
            'description' => 'Quem publica uma chave PGP costuma trabalhar em tecnologia, jornalismo ou segurança.' . "\nIdentidades na chave: " . implode('; ', array_slice(array_keys($ids), 0, 10)) . "\nCriada em: " . fmt_date($date, 'd/m/Y') . "\nQualquer pessoa pode carregar uma chave com o email de outra: confirme por outra via.",
            'data' => ['identidades' => array_keys($ids), 'chaves' => $keys]]);
        foreach (array_slice(array_keys($others), 0, 5) as $o) {
            $c->relate($c->self(), $c->entity('email', $o), 'na mesma chave PGP', "A mesma chave pública junta os dois endereços.", $web, 'indication');
        }
    }

    private function infostealer(CollectContext $c, string $v): void
    {
        $dom = $c->type === 'domain';
        $r = $c->http->json('https://cavalier.hudsonrock.com/api/json/v2/osint-tools/' . ($dom ? 'search-by-domain?domain=' : 'search-by-email?email=') . rawurlencode($v), ['ttl' => 86400, 'timeout' => 25]);
        $url = 'https://www.hudsonrock.com/threat-intelligence-cybercrime-tools';
        if ($dom) {
            $e = (int) ($r['employees'] ?? 0);
            $u = (int) ($r['users'] ?? 0);
            if (!$e && !$u) {
                $c->none('Sem computadores infetados associados a este domínio.');
                return;
            }
            $c->finding(['title' => "Contas roubadas por malware: $e de funcionários, $u de utilizadores", 'category' => 'exposicao', 'assertion' => 'indication', 'severity' => $e ? 'high' : 'medium', 'url' => $url,
                'description' => "Computadores infetados com programas que roubam palavras-passe tinham sessões neste domínio.\nFuncionários: $e (último caso: " . fmt_date($r['last_employee_compromised'] ?? null, 'd/m/Y') . ")\nUtilizadores: $u (último caso: " . fmt_date($r['last_user_compromised'] ?? null, 'd/m/Y') . ")\nA organização deve obrigar à troca de palavras-passe. Não foram recolhidas credenciais.", 'data' => ['funcionarios' => $e, 'utilizadores' => $u]]);
            return;
        }
        $s = $r['stealers'] ?? [];
        if (!$s) {
            $c->none('Este email não aparece em computadores infetados conhecidos.');
            return;
        }
        $d = array_map(static fn ($x) => substr((string) ($x['date_compromised'] ?? ''), 0, 10), $s);
        sort($d);
        $n = count($s);
        $c->finding(['title' => $n === 1 ? 'Usado num computador infetado por malware' : "Usado em $n computadores infetados por malware", 'category' => 'exposicao', 'assertion' => 'indication', 'severity' => 'high', 'url' => $url,
            'description' => 'Um programa que rouba palavras-passe copiou dados de um computador onde este email era usado.' . "\nDatas: " . implode(', ', array_map(static fn ($x) => fmt_date($x, 'd/m/Y'), $d)) . "\nO titular deve limpar o computador e mudar todas as palavras-passe. A plataforma guarda só as datas; não recolhe credenciais.", 'data' => ['casos' => $n, 'datas' => $d]]);
    }

    private function phone(CollectContext $c, string $v): void
    {
        $u = PhoneNumberUtil::getInstance();
        $n = $u->parse($v);
        $nat = $u->format($n, F::NATIONAL);
        $int = $u->format($n, F::INTERNATIONAL);
        $digits = ltrim($v, '+');
        $forms = array_values(array_unique([$v, $int, $nat, $digits, '00' . $digits, preg_replace('/\D/', '', $nat), str_replace(' ', '-', $int)]));
        $any = '(' . implode(' OR ', array_map(static fn ($f) => "\"$f\"", $forms)) . ')';
        $g = static fn (string $q) => 'https://www.google.com/search?q=' . rawurlencode($q);
        $links = ['Em toda a Web' => $g($any), 'Redes sociais' => $g("$any (site:facebook.com OR site:instagram.com OR site:linkedin.com OR site:x.com OR site:tiktok.com)"), 'Classificados' => $g("$any (vende OR vendo OR aluga OR anúncio)"), 'Denúncias de burla' => $g("$any (burla OR fraude OR spam OR scam OR golpe)"),
            'Documentos' => $g("$any (filetype:pdf OR filetype:xls OR filetype:xlsx OR filetype:doc OR filetype:docx)"), 'Sites moçambicanos' => $g("$any site:mz"), 'Empresas no mapa' => 'https://www.google.com/maps/search/' . rawurlencode($int)];
        $c->finding(['title' => 'Pesquisas preparadas com todas as formas de escrever o número', 'category' => 'manual', 'assertion' => 'unverified',
            'description' => 'Cada botão procura o número escrito de ' . count($forms) . ' maneiras: ' . implode('  |  ', $forms) . '. Um número publicado numa página pode ter mudado de titular.', 'data' => ['formas' => $forms, 'ligacoes' => $links]]);
        $c->outcome = SourceException::MANUAL;
        $c->message = count($links) . ' pesquisas para abrir no browser.';
    }

    private function dorks(CollectContext $c, string $v): void
    {
        $g = static fn (string $q) => 'https://www.google.com/search?q=' . rawurlencode($q);
        if ($c->type === 'domain') {
            $links = ['Documentos publicados' => $g("site:$v (filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:pptx)"), 'Pastas abertas' => $g("site:$v intitle:\"index of\""), 'Páginas de entrada' => $g("site:$v (inurl:login OR inurl:admin OR inurl:painel)"), 'Mensagens de erro' => $g("site:$v (\"sql syntax\" OR \"fatal error\" OR \"warning: mysql\")"),
                'Subdomínios indexados' => $g("site:*.$v -site:www.$v"), 'Emails da organização' => $g("\"@$v\" -site:$v"), 'Textos partilhados' => $g("\"$v\" (site:pastebin.com OR site:rentry.co OR site:ghostbin.com)"), 'Código no GitHub' => 'https://github.com/search?type=code&q=' . rawurlencode("\"$v\""), 'Funcionários no LinkedIn' => $g("site:linkedin.com/in \"" . strtok($v, '.') . '"'), 'Notícias' => 'https://news.google.com/search?q=' . rawurlencode("\"$v\"")];
        } else {
            $q = "\"$v\"";
            $links = ['Em toda a Web' => $g($q), 'Documentos' => $g("$q (filetype:pdf OR filetype:xlsx OR filetype:docx OR filetype:csv)"), 'Textos partilhados' => $g("$q (site:pastebin.com OR site:rentry.co OR site:ghostbin.com)"), 'Código no GitHub' => 'https://github.com/search?type=code&q=' . rawurlencode($q), 'Fóruns' => $g("$q (inurl:forum OR inurl:thread OR inurl:topic)"), 'Redes sociais' => $g("$q (site:facebook.com OR site:instagram.com OR site:linkedin.com OR site:x.com)"), 'Sites moçambicanos' => $g("$q site:mz")];
        }
        $c->finding(['title' => 'Consultas avançadas prontas a abrir', 'category' => 'manual', 'assertion' => 'unverified', 'description' => 'Cada botão abre uma pesquisa especializada. Registe como evidência o que for relevante.', 'data' => ['ligacoes' => $links]]);
        $c->outcome = SourceException::MANUAL;
        $c->message = count($links) . ' consultas para abrir no browser.';
    }
}
