<?php
declare(strict_types=1);

namespace App\Modules\Tools;

use App\Engines\{CollectContext, Collector};
use App\Services\{HttpResult, IndicatorParser, OpenData, SourceClient, SourceException};

/**
 * Análise passiva de um site, com as bases do Wappalyzer (wappalyzergo), wafw00f, Retire.js e Gitleaks,
 * o método do LinkFinder e o identificador de ícone do FavFreak. Só lê o que qualquer visitante recebe.
 */
final class SiteScan extends Collector
{
    public const VARIANTS = ['stack' => 'Wappalyzer: tecnologias', 'firewall' => 'wafw00f: firewall', 'libraries' => 'Retire.js: bibliotecas vulneráveis', 'secrets' => 'Gitleaks: credenciais expostas', 'endpoints' => 'LinkFinder: caminhos no código', 'favicon' => 'FavFreak: ícone do site'];
    private const CDN = '/(?:^|\.)(?:jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|code\.jquery\.com|ajax\.googleapis\.com|bootstrapcdn\.com)$/';

    public function __construct(private string $variant)
    {
    }

    public function slug(): string { return 'site.' . $this->variant; }
    public function module(): string { return $this->variant === 'stack' || $this->variant === 'favicon' ? 'domain' : 'url'; }
    public function source(): string { return self::VARIANTS[$this->variant]; }

    public function collect(CollectContext $c): void
    {
        $this->{$this->variant}($c, self::page($c));
    }

    public static function page(CollectContext $c): HttpResult
    {
        $o = ['accept' => [400, 401, 403, 404, 405, 410, 429, 451, 500, 502, 503], 'ttl' => 3600, 'max' => 2_000_000, 'headers' => ['Accept' => 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.5', 'Accept-Language' => 'pt,en;q=0.7']];
        if ($c->type === 'url') {
            return $c->http->get($c->value, $o);
        }
        try {
            return $c->http->get("https://{$c->value}/", $o);
        } catch (SourceException) {
            return $c->http->get("http://{$c->value}/", $o);
        }
    }

    /** @return string[] endereços absolutos dos scripts da página */
    private static function scripts(HttpResult $r): array
    {
        preg_match_all('/<script[^>]+src\s*=\s*["\']?([^"\'\s>]+)/i', $r->body, $m);
        return array_values(array_unique(array_map(static fn ($s) => SourceClient::absolute($r->url, html_entity_decode($s)), $m[1])));
    }

    /** @return array<string,string> endereço => código, dos scripts do próprio site e das CDN públicas de bibliotecas */
    private static function code(CollectContext $c, HttpResult $r, bool $cdn): array
    {
        $own = IndicatorParser::registrable((string) parse_url($r->url, PHP_URL_HOST));
        $out = [];
        foreach (self::scripts($r) as $s) {
            $h = (string) parse_url($s, PHP_URL_HOST);
            if (count($out) >= 10 || !(IndicatorParser::registrable($h) === $own || ($cdn && preg_match(self::CDN, $h)))) {
                continue;
            }
            try {
                $out[$s] = $c->http->get($s, ['ttl' => 3600, 'timeout' => 10, 'max' => 1_400_000])->body;
            } catch (SourceException) {
            }
        }
        return $out;
    }

    /** @return array<string,string> nome => valor (o valor pode ser vazio) */
    private static function cookies(HttpResult $r): array
    {
        $out = [];
        foreach (explode("\n", $r->headers['set-cookie'] ?? '') as $l) {
            if (str_contains($l, '=')) {
                [$k, $v] = explode('=', strtok($l, ';'), 2);
                $out[strtolower(trim($k))] = $v;
            }
        }
        return $out;
    }

    private function stack(CollectContext $c, HttpResult $r): void
    {
        $html = substr($r->body, 0, 400_000);
        $src = self::scripts($r);
        $cookies = self::cookies($r);
        $meta = [];
        preg_match_all('/<meta\s[^>]*>/i', $html, $m);
        foreach ($m[0] as $t) {
            if (preg_match('/(?:name|property)\s*=\s*["\']([^"\']+)/i', $t, $n) && preg_match('/content\s*=\s*(["\'])(.*?)\1/is', $t, $v)) {
                $meta[strtolower($n[1])] = $v[2];
            }
        }
        $found = [];
        $apps = OpenData::load('tecnologias');
        $try = static function (string $name, string $pattern, string $subject) use (&$found): void {
            $p = explode('\\;', $pattern);
            $rule = array_shift($p);
            $version = '';
            foreach ($p as $x) {
                if (str_starts_with($x, 'confidence:') && (int) substr($x, 11) < 50) {
                    return;
                }
                if (str_starts_with($x, 'version:')) {
                    $version = substr($x, 8);
                }
            }
            $m = $rule === '' ? [''] : OpenData::match($rule, $subject);
            if ($m === null) {
                return;
            }
            $v = preg_match('/^\\\\(\d)$/', $version, $g) ? ($m[(int) $g[1]] ?? '') : '';
            $found[$name] = ($found[$name] ?? '') ?: (preg_match('/^\d[\w.\-]{0,20}$/', $v) ? $v : '');
        };
        foreach ($apps as $name => $a) {
            foreach ($a['h'] ?? [] as $k => $p) {
                if (isset($r->headers[$k])) { $try($name, $p, $r->headers[$k]); }
            }
            foreach ($a['k'] ?? [] as $k => $p) {
                if (isset($cookies[$k])) { $try($name, $p, $cookies[$k]); }
            }
            foreach ($a['m'] ?? [] as $k => $p) {
                if (isset($meta[$k])) { $try($name, $p, $meta[$k]); }
            }
            foreach ($src ? ($a['s'] ?? []) : [] as $p) {
                foreach ($src as $s) { $try($name, $p, $s); }
            }
            foreach ($a['t'] ?? [] as $p) {
                $try($name, $p, $html);
            }
        }
        foreach (array_keys($found) as $n) {
            foreach ($apps[$n]['i'] ?? [] as $i) {
                $found[$i] ??= '';
            }
        }
        if (!$found) {
            $c->none('Nenhuma das ' . count($apps) . ' tecnologias conhecidas foi reconhecida.');
            return;
        }
        $cat = [];
        foreach ($found as $n => $v) {
            $cat[$apps[$n]['c'] ?? 'Diversos'][] = trim("$n $v");
        }
        ksort($cat);
        $lines = [];
        foreach ($cat as $k => $v) {
            sort($v);
            $lines[] = "$k: " . implode(', ', $v);
        }
        $n = count($found);
        $c->finding(['title' => $n === 1 ? 'Site construído com 1 tecnologia reconhecida' : "Site construído com $n tecnologias reconhecidas", 'category' => 'tecnologia', 'assertion' => 'indication', 'url' => $r->url,
            'description' => implode("\n", $lines) . "\nReconhecidas pelas marcas que deixam no código, entre " . count($apps) . ' conhecidas.', 'data' => ['tecnologias' => $cat]]);
    }

    private function firewall(CollectContext $c, HttpResult $r): void
    {
        $cookies = str_replace("\n", '; ', $r->headers['set-cookie'] ?? '');
        $hit = [];
        $all = OpenData::load('firewalls');
        foreach ($all as $name => $s) {
            foreach ($s['h'] ?? [] as [$k, $p]) {
                if (isset($r->headers[$k]) && OpenData::match($p, $r->headers[$k])) { $hit[$name] = "cabeçalho $k"; }
            }
            foreach ($cookies !== '' ? ($s['k'] ?? []) : [] as $p) {
                if (OpenData::match($p, $cookies)) { $hit[$name] = 'cookie característico'; }
            }
            foreach ($s['t'] ?? [] as $p) {
                if (OpenData::match($p, $r->body)) { $hit[$name] = 'texto da página'; }
            }
        }
        if (!$hit) {
            $c->none('Nenhuma das ' . count($all) . ' firewalls conhecidas deixou marcas na resposta normal. Pode existir uma que não se identifica.');
            return;
        }
        $c->finding(['title' => 'Protegido por ' . implode(', ', array_keys($hit)), 'category' => 'tecnologia', 'assertion' => 'indication', 'url' => $r->url,
            'description' => "O site está atrás de um serviço que filtra ataques e esconde o servidor real. O endereço IP visível pode ser o da proteção, não o do dono.\n" . implode("\n", array_map(static fn ($k, $v) => "$k: identificado por $v", array_keys($hit), $hit)) . "\nNão foi enviado nenhum ataque de teste.", 'data' => ['firewalls' => $hit]]);
    }

    private function libraries(CollectContext $c, HttpResult $r): void
    {
        $src = self::scripts($r);
        $code = self::code($c, $r, true);
        $seen = [];
        $db = OpenData::load('bibliotecas');
        foreach ($db as $name => $l) {
            foreach ($src as $s) {
                foreach ([...$l['u'], ...array_map(static fn ($p) => "/$p", array_map(static fn ($p) => ltrim($p, '^'), $l['f']))] as $p) {
                    if ($m = OpenData::match($p, strtok($s, '?'))) { $seen[$name][preg_replace('/\.(?:min|slim|pack)\b.*/', '', $m[1] ?? '')] = $s; }
                }
            }
            foreach ($code as $s => $js) {
                foreach ($l['t'] as $p) {
                    if ($m = OpenData::match($p, $js, '')) { $seen[$name][$m[1] ?? ''] = $s; break; }
                }
            }
        }
        $bad = $ok = [];
        $worst = 0;
        $rank = ['low' => 1, 'medium' => 2, 'high' => 3, 'critical' => 3];
        foreach ($seen as $name => $versions) {
            foreach (array_filter($versions, static fn ($k) => preg_match('/^\d/', (string) $k), ARRAY_FILTER_USE_KEY) as $v => $s) {
                $cves = [];
                foreach ($db[$name]['v'] as $x) {
                    if (version_compare((string) $v, $x['b'], '<') && (!$x['a'] || version_compare((string) $v, $x['a'], '>='))) {
                        $cves[] = $x['c'][0] ?? 'aviso sem CVE';
                        $worst = max($worst, $rank[$x['g']] ?? 1);
                    }
                }
                $cves ? $bad["$name $v"] = [array_values(array_unique($cves)), $s] : $ok["$name $v"] = $s;
            }
        }
        if (!$bad) {
            $c->none($ok ? 'Bibliotecas identificadas, sem falhas conhecidas: ' . implode(', ', array_keys($ok)) . '.' : 'Nenhuma biblioteca JavaScript com versão identificável.');
            return;
        }
        $lines = [];
        foreach ($bad as $n => [$cves, $s]) {
            $lines[] = "$n: " . implode(', ', array_slice($cves, 0, 6)) . (count($cves) > 6 ? ' e mais ' . (count($cves) - 6) : '');
        }
        $n = count($bad);
        $c->finding(['title' => $n === 1 ? '1 biblioteca com falhas de segurança conhecidas' : "$n bibliotecas com falhas de segurança conhecidas", 'category' => 'alerta', 'assertion' => 'indication', 'severity' => $worst >= 3 ? 'medium' : 'low', 'url' => $r->url,
            'description' => "O site usa versões antigas, com falhas publicadas:\n" . implode("\n", $lines) . "\nA falha existe na biblioteca; se é explorável depende de como o site a usa. A correção é atualizar." . ($ok ? "\nSem falhas conhecidas: " . implode(', ', array_keys($ok)) : ''),
            'data' => ['vulneraveis' => array_map(static fn ($x) => implode(', ', $x[0]), $bad), 'em_dia' => array_keys($ok)]]);
    }

    private function secrets(CollectContext $c, HttpResult $r): void
    {
        $files = [$r->url => $r->body] + self::code($c, $r, false);
        $hits = [];
        foreach ($files as $u => $text) {
            $low = strtolower($text);
            foreach (OpenData::load('segredos') as $rule) {
                if ($rule['k'] && !array_filter($rule['k'], static fn ($k) => str_contains($low, $k))) {
                    continue;
                }
                $m = OpenData::match($rule['r'], $text, '');
                $v = $m ? ($m[$rule['g'] ?: (isset($m[1]) ? 1 : 0)] ?? $m[0]) : '';
                if ($v !== '' && self::entropy($v) >= $rule['e'] && !preg_match('/example|xxxx|your[_-]|placeholder/i', $v)) {
                    // O valor nunca é guardado: só o suficiente para o dono o reconhecer.
                    $hits[] = ['tipo' => self::secretName($rule['i']), 'inicio' => mb_substr(utf8($v), 0, 4) . '…', 'tamanho' => strlen($v), 'ficheiro' => $u, 'comum' => $rule['i'] === 'gcp-api-key'];
                }
            }
        }
        if (!$hits) {
            $c->none(count($files) . ' ficheiros da página verificados: nenhuma credencial exposta.');
            return;
        }
        $grave = array_filter($hits, static fn ($h) => !$h['comum']);
        $c->finding(['title' => count($hits) === 1 ? '1 possível credencial no código público do site' : count($hits) . ' possíveis credenciais no código público do site', 'category' => 'alerta', 'assertion' => 'indication', 'severity' => $grave ? 'high' : 'low', 'url' => $r->url,
            'description' => implode("\n", array_map(static fn ($h) => "{$h['tipo']}: começa por {$h['inicio']} ({$h['tamanho']} caracteres), em {$h['ficheiro']}", $hits))
                . ($grave ? "\nQualquer visitante as pode copiar. O dono deve revogá-las." : "\nAs chaves Google para mapas são públicas por natureza; devem estar limitadas ao domínio.") . ' A plataforma não guardou os valores nem os testou.',
            'data' => ['ocorrencias' => $hits]]);
    }

    private static function secretName(string $id): string
    {
        return ucfirst(trim(preg_replace(['/\bapi (?:key|token)\b/', '/\baccess token\b/', '/\bprivate key\b/', '/\bsecret key\b/', '/\bsecret\b/', '/\btoken\b/', '/\bkey\b/'], ['(chave de API)', '(código de acesso)', '(chave privada)', '(chave secreta)', '(segredo)', '(código)', '(chave)'], str_replace('-', ' ', $id))));
    }

    private static function entropy(string $s): float
    {
        $e = 0.0;
        $n = strlen($s);
        foreach (count_chars($s, 1) as $k) {
            $e -= $k / $n * log($k / $n, 2);
        }
        return $e;
    }

    private function endpoints(CollectContext $c, HttpResult $r): void
    {
        $code = self::code($c, $r, false);
        $own = IndicatorParser::registrable((string) parse_url($r->url, PHP_URL_HOST));
        $paths = $hosts = [];
        foreach ($code + [$r->url => $r->body] as $js) {
            preg_match_all('#["\'`]((?:https?:)?//[a-z0-9.-]+\.[a-z]{2,}[^"\'`\s<>\\\\]{0,200}|/[a-z0-9_-][a-z0-9_./-]{2,120}(?:\?[^"\'`\s<>]{0,80})?)["\'`]#i', $js, $m);
            foreach ($m[1] as $p) {
                if (str_contains($p, '//')) {
                    $h = strtolower((string) parse_url(str_starts_with($p, '//') ? "https:$p" : $p, PHP_URL_HOST));
                    if ($h && IndicatorParser::registrable($h) !== $own) {
                        $hosts[$h] = true;
                        continue;
                    }
                    $p = (string) parse_url($p, PHP_URL_PATH);
                }
                if (preg_match('#/(?:api|v\d|graphql|rest|ajax|auth|admin|login|upload|download|user|account|config|internal|backend|painel)#i', $p) && !preg_match('/\.(?:css|js|png|jpe?g|svg|gif|webp|woff2?|ico)(?:$|\?)/i', $p)) {
                    $paths[$p] = true;
                }
            }
        }
        unset($hosts['www.w3.org'], $hosts['w3.org'], $hosts['schema.org'], $hosts['www.schema.org']);
        if (!$paths && !$hosts) {
            $c->none('O código da página não refere caminhos nem serviços adicionais.');
            return;
        }
        ksort($paths);
        ksort($hosts);
        $c->finding(['title' => plural(count($paths), 'caminho interno', 'caminhos internos') . ' e ' . plural(count($hosts), 'serviço externo', 'serviços externos') . ' no código', 'category' => 'tecnico', 'assertion' => 'fact', 'url' => $r->url,
            'description' => ($paths ? 'Caminhos usados pelo site: ' . implode('  ', array_slice(array_keys($paths), 0, 50)) . "\n" : '') . ($hosts ? 'Serviços de terceiros com que comunica: ' . implode(', ', array_slice(array_keys($hosts), 0, 50)) . "\n" : '') . 'Foram apenas lidos no código: não foi feito nenhum pedido a estes endereços.',
            'data' => ['caminhos' => array_slice(array_keys($paths), 0, 200), 'servicos' => array_slice(array_keys($hosts), 0, 200)]]);
    }

    private function favicon(CollectContext $c, HttpResult $r): void
    {
        $icon = '/favicon.ico';
        preg_match_all('/<link\s[^>]*>/i', $r->body, $m);
        foreach ($m[0] as $t) {
            if (preg_match('/rel\s*=\s*["\'][^"\']*\bicon\b/i', $t) && preg_match('/href\s*=\s*["\']([^"\']+)/i', $t, $h)) {
                $icon = html_entity_decode($h[1]);
                break;
            }
        }
        if (str_starts_with($icon, 'data:')) {
            $c->none('O ícone está incluído na própria página.');
            return;
        }
        $u = SourceClient::absolute($r->url, $icon);
        $i = $c->http->get($u, ['ttl' => 0, 'max' => 500_000]);
        if (str_contains($i->headers['content-type'] ?? '', 'html') || $i->body === '') {
            $c->none('O site não tem ícone próprio.');
            return;
        }
        $hash = self::iconHash($i->body);
        $md5 = md5($i->body);
        $c->finding(['title' => 'Impressão digital do ícone do site', 'category' => 'tecnico', 'assertion' => 'fact', 'url' => $u, 'image' => $u,
            'description' => "O ícone é quase sempre igual em todos os sites do mesmo dono e nas cópias falsas. Estes botões procuram outros servidores com o mesmo ícone.\nIdentificador: $hash",
            'data' => ['mmh3' => $hash, 'md5' => $md5, 'ligacoes' => ['Shodan' => 'https://www.shodan.io/search?query=' . rawurlencode("http.favicon.hash:$hash"), 'FOFA' => 'https://en.fofa.info/result?qbase64=' . rawurlencode(base64_encode("icon_hash=\"$hash\"")), 'Censys' => 'https://search.censys.io/search?resource=hosts&q=' . rawurlencode("services.http.response.favicons.md5_hash=\"$md5\"")]]]);
    }

    /** Hash usado pelo Shodan: MurmurHash3 do ícone em base64 com quebras de linha a cada 76 caracteres. */
    public static function iconHash(string $bytes): int
    {
        $n = hexdec(hash('murmur3a', chunk_split(base64_encode($bytes), 76, "\n")));
        return $n >= 0x80000000 ? $n - 0x100000000 : $n;
    }
}
