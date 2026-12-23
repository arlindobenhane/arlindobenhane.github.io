<?php
declare(strict_types=1);

namespace App\Modules\Tools;

use App\Engines\{CollectContext, Collector};
use App\Services\{IndicatorParser, SourceClient, SourceException, TextIndicators};

/** Conteúdo público de um site: páginas de contacto (método do Photon), ficheiros normalizados, arquivo (gau) e documentos (metagoofil). */
final class SiteContent extends Collector
{
    public const VARIANTS = ['crawl' => 'Photon: contactos no site', 'wellknown' => 'Ficheiros públicos do site', 'archived' => 'gau: endereços arquivados', 'urlscan' => 'urlscan.io'];
    private const ABOUT = '/contac|contat|sobre|about|equipa|equipe|team|quem-somos|empresa|company|impressum|legal|privac|suporte|support|ajuda|help|imprensa|press|direc/i';

    public function __construct(private string $variant)
    {
    }

    public function slug(): string { return 'content.' . $this->variant; }
    public function module(): string { return 'domain'; }
    public function source(): string { return self::VARIANTS[$this->variant]; }

    public function collect(CollectContext $c): void
    {
        $this->{$this->variant}($c);
    }

    private static function robots(CollectContext $c, string $root): array
    {
        try {
            $r = $c->http->get("$root/robots.txt", ['ttl' => 3600, 'timeout' => 10, 'max' => 300_000]);
        } catch (SourceException) {
            return [[], [], ''];
        }
        if (stripos($r->headers['content-type'] ?? '', 'html') !== false) {
            return [[], [], ''];
        }
        $rules = $maps = [];
        $mine = false;
        foreach (preg_split('/\R/', $r->body) as $l) {
            if (preg_match('/^\s*user-agent:\s*(.+?)\s*$/i', $l, $m)) {
                $mine = $m[1] === '*';
            } elseif ($mine && preg_match('/^\s*disallow:\s*(\S+)/i', $l, $m)) {
                $rules[] = $m[1];
            } elseif (preg_match('/^\s*sitemap:\s*(\S+)/i', $l, $m)) {
                $maps[] = $m[1];
            }
        }
        return [array_values(array_unique($rules)), $maps, $r->url];
    }

    private function crawl(CollectContext $c): void
    {
        $home = SiteScan::page($c);
        $host = strtolower((string) parse_url($home->url, PHP_URL_HOST));
        $root = parse_url($home->url, PHP_URL_SCHEME) . "://$host";
        [$deny] = self::robots($c, $root);
        preg_match_all('/<a\s[^>]*href\s*=\s*["\']([^"\'#]+)[^>]*>(.*?)<\/a>/is', $home->body, $m, PREG_SET_ORDER);
        $next = $docs = [];
        foreach ($m as [, $href, $text]) {
            $u = strtok(SourceClient::absolute($home->url, html_entity_decode($href)), '#');
            $path = (string) parse_url($u, PHP_URL_PATH);
            if (strtolower((string) parse_url($u, PHP_URL_HOST)) !== $host || !preg_match('#^https?:#i', $u)) {
                continue;
            }
            if (preg_match('/\.(?:pdf|docx?|xlsx?|pptx?|odt|csv)$/i', $path)) {
                $docs[$u] = true;
            } elseif (preg_match(self::ABOUT, $path . ' ' . strip_tags($text)) && !array_filter($deny, static fn ($d) => $d !== '' && str_starts_with($path, rtrim($d, '*')))) {
                $next[$u] = true;
            }
        }
        $where = ['email' => [], 'phone' => []];
        $read = 0;
        foreach (array_slice(array_keys($next), 0, 8) as $u) {
            try {
                $r = $c->http->get($u, ['ttl' => 3600, 'timeout' => 12, 'max' => 1_500_000]);
            } catch (SourceException) {
                continue;
            }
            $read++;
            $body = preg_replace('#<(script|style|noscript)\b.*?</\1>#is', ' ', $r->body);
            preg_match_all('/(?:mailto|tel):([^"\'?>]+)/i', $body, $x);
            $t = TextIndicators::extract(utf8(html_entity_decode(strip_tags(str_replace('<', ' <', $body)) . ' ' . rawurldecode(implode(' ', $x[1])))), 20);
            foreach (['email', 'phone'] as $k) {
                foreach ($t[$k] as $v) {
                    $where[$k][$v] ??= $r->url;
                }
            }
            preg_match_all('/href\s*=\s*["\']([^"\']+\.(?:pdf|docx?|xlsx?|pptx?|odt|csv))["\'?]/i', $r->body, $x);
            foreach ($x[1] as $d) {
                $docs[SourceClient::absolute($r->url, html_entity_decode($d))] = true;
            }
        }
        if (!$where['email'] && !$where['phone'] && !$docs) {
            $c->none($read ? "$read páginas institucionais lidas, sem contactos nem documentos." : 'A página inicial não liga a páginas de contacto ou institucionais.');
            return;
        }
        $lines = [];
        foreach (['email' => 'Emails', 'phone' => 'Telefones'] as $k => $label) {
            $where[$k] = array_slice($where[$k], 0, 15, true);
            if ($where[$k]) {
                $lines[] = "$label: " . implode(', ', array_keys($where[$k]));
            }
        }
        if ($docs) {
            $lines[] = 'Documentos: ' . implode(' ', array_slice(array_keys($docs), 0, 15));
        }
        $c->finding(['title' => 'Publicados no site: ' . plural(count($where['email']), 'email', 'emails') . ', ' . plural(count($where['phone']), 'telefone', 'telefones') . ' e ' . plural(count($docs), 'documento', 'documentos'), 'category' => 'contactos', 'assertion' => 'fact', 'url' => $home->url,
            'description' => "Lidas $read páginas institucionais do próprio site (contactos, sobre, equipa).\n" . implode("\n", $lines), 'data' => ['emails' => $where['email'], 'telefones' => $where['phone'], 'documentos' => array_slice(array_keys($docs), 0, 50)]]);
        foreach ($where as $k => $list) {
            foreach (array_slice($list, 0, 10, true) as $v => $u) {
                $c->relate($c->self(), $c->entity($k, (string) $v), 'publica contacto', "$v está publicado em $u.", $u);
            }
        }
    }

    private function wellknown(CollectContext $c): void
    {
        $root = "https://{$c->value}";
        [$deny, $maps, $url] = self::robots($c, $root);
        $lines = $data = [];
        if ($deny) {
            $lines[] = 'Áreas que o site pede aos motores de pesquisa para não mostrar: ' . implode('  ', array_slice($deny, 0, 40));
            $data['ocultado'] = $deny;
        }
        $o = ['ttl' => 3600, 'timeout' => 10, 'max' => 3_000_000];
        try {
            $s = $c->http->get($maps[0] ?? "$root/sitemap.xml", $o);
            preg_match_all('#<loc>\s*([^<\s]+)\s*</loc>#i', $s->body, $m);
            if ($m[1]) {
                $index = stripos($s->body, '<sitemapindex') !== false;
                $lines[] = $index ? 'O mapa do site está dividido em ' . count($m[1]) . ' partes: ' . implode(' ', array_slice($m[1], 0, 8)) : 'O mapa do site declara ' . count($m[1]) . ' páginas.';
                if (preg_match_all('#<lastmod>\s*([\d-]{10})#i', $s->body, $d)) {
                    $lines[] = 'Última atualização declarada: ' . fmt_date(max($d[1]), 'd/m/Y');
                }
                $data['mapa'] = array_slice($m[1], 0, 100);
            }
        } catch (SourceException) {
        }
        foreach (['.well-known/security.txt', 'security.txt', 'humans.txt'] as $f) {
            try {
                $t = $c->http->get("$root/$f", $o);
            } catch (SourceException) {
                continue;
            }
            if (stripos($t->headers['content-type'] ?? '', 'text/plain') === false || trim($t->body) === '') {
                continue;
            }
            if (str_contains($f, 'security')) {
                if (isset($data['seguranca']) || !preg_match_all('/^(Contact|Expires|Policy|Acknowledgments|Preferred-Languages):\s*(.+?)\s*$/mi', $t->body, $m, PREG_SET_ORDER)) {
                    continue;
                }
                $pt = ['contact' => 'contacto', 'expires' => 'válido até', 'policy' => 'política', 'acknowledgments' => 'agradecimentos', 'preferred-languages' => 'idiomas'];
                $data['seguranca'] = array_map(static fn ($x) => $pt[strtolower($x[1])] . ': ' . $x[2], $m);
                $lines[] = 'Contacto oficial para falhas de segurança (security.txt): ' . implode('; ', $data['seguranca']);
            } else {
                $data['autores'] = excerpt($t->body, 600);
                $lines[] = 'Créditos do site (humans.txt): ' . $data['autores'];
            }
        }
        if (!$lines) {
            $c->none('O site não publica robots.txt, mapa, security.txt nem humans.txt com informação útil.');
            return;
        }
        $c->finding(['title' => 'O que o site declara sobre si próprio', 'category' => 'tecnico', 'assertion' => 'fact', 'url' => $url ?: "$root/robots.txt", 'description' => implode("\n", $lines), 'data' => $data]);
    }

    private function archived(CollectContext $c): void
    {
        $d = $c->value;
        $q = 'https://web.archive.org/cdx/search/cdx?' . http_build_query(['url' => "*.$d/*", 'output' => 'json', 'fl' => 'original,timestamp,statuscode', 'collapse' => 'urlkey', 'limit' => 4000]);
        $rows = json_decode($c->http->get($q, ['ttl' => 86400, 'timeout' => 40, 'max' => 5_000_000])->body, true) ?: [];
        array_shift($rows);
        if (!$rows) {
            $c->none('Sem endereços arquivados.');
            return;
        }
        $docs = $risk = $years = [];
        foreach ($rows as [$u, $ts, $st]) {
            $years[substr($ts, 0, 4)] = ($years[substr($ts, 0, 4)] ?? 0) + 1;
            $copy = "https://web.archive.org/web/$ts/$u";
            $p = (string) parse_url($u, PHP_URL_PATH);
            if ($st !== '200' && $st !== '-') {
                continue;
            }
            if (preg_match('/\.(?:pdf|docx?|xlsx?|pptx?|odt|csv)$/i', $p)) {
                $docs[rawurldecode(basename($p))] = $copy;
            } elseif (preg_match('#\.(?:sql|bak|old|zip|rar|7z|tar|gz|env|log|ini|conf|yml|pem|key)$|/\.git/|phpinfo|/backup#i', $p)) {
                $risk[$p] = $copy;
            }
        }
        ksort($years);
        $c->finding(['title' => count($rows) . (count($rows) >= 4000 ? '+' : '') . ' endereços antigos do site no arquivo da Internet', 'category' => 'historico', 'assertion' => 'fact', 'url' => "https://web.archive.org/web/*/$d/*",
            'description' => "Páginas guardadas ao longo do tempo, mesmo que já tenham sido apagadas do site.\nPrimeira cópia por ano: " . implode(', ', array_map(static fn ($k, $v) => "$k ($v)", array_keys($years), $years)), 'data' => ['por_ano' => $years]]);
        if ($docs) {
            $c->finding(['title' => plural(count($docs), 'documento publicado', 'documentos publicados') . ' pelo site', 'category' => 'documentos', 'assertion' => 'fact', 'url' => "https://web.archive.org/web/*/$d/*",
                'description' => 'Ficheiros que estiveram disponíveis ao público. Descarregue o que interessar e carregue-o numa investigação para ler autor, datas e programa usado.', 'data' => ['ligacoes' => array_slice($docs, 0, 40, true), 'total' => count($docs)]]);
        }
        if ($risk) {
            $c->finding(['title' => plural(count($risk), 'ficheiro sensível esteve acessível', 'ficheiros sensíveis estiveram acessíveis'), 'category' => 'alerta', 'assertion' => 'indication', 'severity' => 'medium', 'url' => "https://web.archive.org/web/*/$d/*",
                'description' => "Nomes típicos de cópias de segurança, bases de dados ou configuração:\n" . implode("\n", array_slice(array_keys($risk), 0, 25)) . "\nO arquivo registou o endereço; o conteúdo não foi aberto. O dono deve confirmar se ainda existem.", 'data' => ['caminhos' => array_slice(array_keys($risk), 0, 100)]]);
        }
    }

    private function urlscan(CollectContext $c): void
    {
        $r = $c->http->json('https://urlscan.io/api/v1/search/?size=100&q=' . rawurlencode('domain:' . $c->value), ['ttl' => 21600]);
        $rows = array_values(array_filter($r['results'] ?? [], static fn ($x) => str_ends_with((string) ($x['page']['domain'] ?? ''), $c->value)));
        if (!$rows) {
            $c->none('Nunca foi analisado publicamente no urlscan.io.');
            return;
        }
        $last = $rows[0];
        $ips = array_count_values(array_filter(array_map(static fn ($x) => $x['page']['ip'] ?? null, $rows)));
        $land = array_unique(array_filter(array_map(static fn ($x) => $x['page']['country'] ?? null, $rows)));
        $c->finding(['title' => 'Fotografia do site em ' . fmt_date($last['task']['time'] ?? null, 'd/m/Y'), 'category' => 'historico', 'assertion' => 'fact', 'url' => $last['result'] ?? 'https://urlscan.io/', 'image' => $last['screenshot'] ?? null,
            'description' => 'O urlscan.io guardou ' . count($rows) . " análises públicas deste domínio.\nEndereço: " . ($last['page']['url'] ?? '—') . "\nServidor: " . ($last['page']['server'] ?? '—') . "\nIPs usados: " . implode(', ', array_slice(array_keys($ips), 0, 10)) . "\nPaíses dos servidores: " . implode(', ', $land),
            'data' => ['analises' => count($rows), 'ips' => $ips, 'paises' => array_values($land)]]);
    }
}
