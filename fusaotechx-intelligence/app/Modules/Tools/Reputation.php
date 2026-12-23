<?php
declare(strict_types=1);

namespace App\Modules\Tools;

use App\Engines\{CollectContext, Collector, Rules};
use App\Services\{IndicatorParser, OpenData, SourceException};

/** Reputação e contexto com listas abertas: IPsum, FireHOL, StevenBlack, Phishing.Database, MISP e módulos do SpiderFoot. */
final class Reputation extends Collector
{
    public const VARIANTS = ['iplists' => 'IPsum, FireHOL e SpiderFoot: listas de IPs', 'domainlists' => 'Phishing.Database e StevenBlack', 'filters' => 'SpiderFoot: filtros DNS de segurança', 'context' => 'MISP warninglists', 'greynoise' => 'GreyNoise', 'isc' => 'SANS Internet Storm Center', 'neighbours' => 'HackerTarget: sites no mesmo IP'];
    private const RAW = 'https://raw.githubusercontent.com/';
    private const IP_LISTS = [
        'FireHOL nível 1' => [self::RAW . 'firehol/blocklist-ipsets/master/firehol_level1.netset', 'redes usadas quase só para ataques'],
        'FireHOL nível 2' => [self::RAW . 'firehol/blocklist-ipsets/master/firehol_level2.netset', 'ataques nas últimas 48 horas'],
        'Blocklist.de' => ['https://lists.blocklist.de/lists/all.txt', 'ataques a servidores denunciados'],
        'GreenSnow' => ['https://blocklist.greensnow.co/greensnow.txt', 'tentativas de intrusão'],
        'CINS Army' => ['https://cinsscore.com/list/ci-badguys.txt', 'reputação muito negativa'],
        'Emerging Threats' => ['https://rules.emergingthreats.net/blockrules/compromised-ips.txt', 'máquinas comprometidas'],
    ];
    private const FILTERS = ['Quad9' => 'https://dns.quad9.net/dns-query', 'Cloudflare Security' => 'https://security.cloudflare-dns.com/dns-query', 'OpenDNS' => 'https://doh.opendns.com/dns-query', 'CleanBrowsing Security' => 'https://doh.cleanbrowsing.org/doh/security-filter/', 'AdGuard' => 'https://dns.adguard-dns.com/dns-query'];

    public function __construct(private string $variant)
    {
    }

    public function slug(): string { return 'open.' . $this->variant; }
    public function module(): string { return in_array($this->variant, ['neighbours'], true) ? 'ip' : 'threat'; }
    public function source(): string { return self::VARIANTS[$this->variant]; }

    public function collect(CollectContext $c): void
    {
        $this->{$this->variant}($c, $c->type === 'url' ? strtolower((string) parse_url($c->value, PHP_URL_HOST)) : $c->value);
    }

    private function iplists(CollectContext $c, string $ip): void
    {
        $hit = $failed = [];
        $n = 0;
        try {
            $text = OpenData::remote($c->http, self::RAW . 'stamparm/ipsum/master/ipsum.txt');
            if (preg_match('/\n' . preg_quote($ip, '/') . '\t(\d+)\n/', $text, $m)) {
                $n = (int) $m[1];
                $hit['IPsum'] = "presente em $n listas negras independentes";
            }
        } catch (SourceException) {
            $failed[] = 'IPsum';
        }
        foreach (self::IP_LISTS as $name => [$url, $why]) {
            try {
                $net = OpenData::ipInList($ip, preg_split('/\s+/', preg_replace('/^[#;].*$/m', '', OpenData::remote($c->http, $url, 21600)), -1, PREG_SPLIT_NO_EMPTY));
                if ($net) {
                    $hit[$name] = $why . ($net !== $ip ? " (rede $net)" : '');
                }
            } catch (SourceException) {
                $failed[] = $name;
            }
        }
        $total = count(self::IP_LISTS) + 1;
        if (count($failed) === $total) {
            throw new SourceException(SourceException::UNAVAILABLE, 'Nenhuma das listas respondeu.', true);
        }
        $off = $failed ? ' Sem resposta: ' . implode(', ', $failed) . '.' : '';
        if (!$hit) {
            $c->none('Não consta em nenhuma das ' . ($total - count($failed)) . " listas verificadas.$off");
            return;
        }
        $k = count($hit);
        $c->finding(['title' => $k === 1 ? 'Denunciado em 1 lista de ataques' : "Denunciado em $k listas de ataques", 'category' => 'reputacao', 'assertion' => 'indication', 'severity' => $k >= 3 || $n >= 5 ? 'high' : ($k === 2 || $n >= 3 ? 'medium' : 'low'), 'url' => 'https://github.com/stamparm/ipsum',
            'description' => implode("\n", array_map(static fn ($a, $b) => "$a: $b", array_keys($hit), $hit)) . "\nOs endereços mudam de dono: a denúncia pode referir-se a um utilizador anterior.$off", 'data' => ['listas' => $hit]]);
    }

    private function domainlists(CollectContext $c, string $d): void
    {
        $names = array_unique([$d, preg_replace('/^www\./', '', $d), "www.$d"]);
        $hit = $failed = [];
        foreach (['Phishing.Database' => ['https://phish.co.za/latest/phishing-domains-ACTIVE.txt', "\n%s\n", 'usado para phishing e ainda ativo'], 'StevenBlack hosts' => [self::RAW . 'StevenBlack/hosts/master/hosts', "\n0.0.0.0 %s\n", 'publicidade, rastreio ou software malicioso']] as $name => [$url, $fmt, $why]) {
            try {
                $text = OpenData::remote($c->http, $url);
                foreach ($names as $x) {
                    if (str_contains($text, sprintf($fmt, $x))) {
                        $hit[$name] = $why;
                    }
                }
            } catch (SourceException) {
                $failed[] = $name;
            }
        }
        if (count($failed) === 2) {
            throw new SourceException(SourceException::UNAVAILABLE, 'As listas não responderam.', true);
        }
        $off = $failed ? ' Sem resposta: ' . implode(', ', $failed) . '.' : '';
        if (!$hit) {
            $c->none("Não consta nas listas de phishing e de bloqueio.$off");
            return;
        }
        $c->finding(['title' => isset($hit['Phishing.Database']) ? 'Domínio denunciado por phishing' : 'Domínio numa lista de bloqueio', 'category' => 'reputacao', 'assertion' => 'indication', 'severity' => isset($hit['Phishing.Database']) && !Rules::isSharedPlatform($d) ? 'high' : 'low', 'url' => isset($hit['Phishing.Database']) ? 'https://github.com/Phishing-Database/Phishing.Database' : 'https://github.com/StevenBlack/hosts',
            'description' => implode("\n", array_map(static fn ($a, $b) => "$a: $b", array_keys($hit), $hit)) . $off, 'data' => ['listas' => $hit]]);
    }

    private function filters(CollectContext $c, string $d): void
    {
        if (!$c->dns->query($d, 'A')) {
            $c->none('O domínio não resolve: não há nada para os filtros bloquearem.');
            return;
        }
        $wire = "\0\0\1\0\0\1\0\0\0\0\0\0" . implode('', array_map(static fn ($l) => chr(strlen($l)) . $l, explode('.', $d))) . "\0\0\1\0\1";
        $q = '?dns=' . rtrim(strtr(base64_encode($wire), '+/', '-_'), '=');
        $res = $c->http->multi(array_map(static fn ($u) => [$u . $q, ['Accept' => 'application/dns-message']], self::FILTERS), 8, 5000);
        $block = $pass = [];
        foreach ($res as $name => $r) {
            if (!$r || $r->status !== 200 || strlen($r->body) < 12) {
                continue;
            }
            self::blocked($r->body) ? $block[] = $name : $pass[] = $name;
        }
        if (!$block && !$pass) {
            throw new SourceException(SourceException::UNAVAILABLE, 'Os serviços de DNS seguro não responderam.', true);
        }
        if (!$block) {
            $c->none('Nenhum filtro o bloqueia. Verificados: ' . implode(', ', $pass) . '.');
            return;
        }
        // O AdGuard também bloqueia publicidade; sozinho não indica perigo.
        $sec = array_diff($block, ['AdGuard']);
        $c->finding(['title' => count($block) . ' de ' . (count($block) + count($pass)) . ' filtros de segurança bloqueiam este domínio', 'category' => 'reputacao', 'assertion' => 'indication', 'severity' => count($sec) >= 2 ? 'high' : ($sec ? 'medium' : 'low'), 'url' => in_array('Quad9', $block, true) ? "https://quad9.net/result/?url=$d" : null,
            'description' => 'Bloqueado por: ' . implode(', ', $block) . '. ' . ($pass ? 'Permitido por: ' . implode(', ', $pass) . '. ' : '') . 'Estes serviços impedem o acesso a sites de phishing e malware.' . ($sec ? '' : ' O AdGuard bloqueia também publicidade e rastreio, sem que haja perigo.'), 'data' => ['bloqueiam' => $block, 'permitem' => $pass]]);
    }

    /** Resposta DNS em formato binário: bloqueio = NXDOMAIN/recusa, sem endereço, ou endereço de página de bloqueio. */
    public static function blocked(string $msg): bool
    {
        $rcode = ord($msg[3]) & 15;
        if ($rcode === 3 || $rcode === 5) {
            return true;
        }
        if ($rcode !== 0) {
            return false;
        }
        $n = unpack('n', $msg, 6)[1];
        $p = 12;
        $skip = static function (int $p) use ($msg): int {
            while ($p < strlen($msg)) {
                $l = ord($msg[$p]);
                if ($l === 0) { return $p + 1; }
                if ($l >= 192) { return $p + 2; }
                $p += $l + 1;
            }
            return $p;
        };
        $p = $skip($p) + 4;
        $ips = [];
        for ($i = 0; $i < $n && $p + 10 < strlen($msg); $i++) {
            $p = $skip($p);
            if ($p + 10 > strlen($msg)) { break; }
            $h = unpack('ntype/nclass/Nttl/nlen', $msg, $p);
            $p += 10;
            if ($h['type'] === 1 && $h['len'] === 4) {
                $ips[] = inet_ntop(substr($msg, $p, 4));
            }
            $p += $h['len'];
        }
        foreach ($ips as $ip) {
            if ($ip === '0.0.0.0' || preg_match('/^146\.112\.61\.1(?:0[4-9]|10)$/', $ip) || in_array($ip, ['94.140.14.33', '94.140.14.35'], true)) {
                return true;
            }
        }
        return false;
    }

    private function context(CollectContext $c, string $v): void
    {
        $hit = [];
        foreach (OpenData::load('listas-misp') as $k => $l) {
            if ($c->type === 'ip') {
                $m = $l['t'] === 'cidr' ? OpenData::ipInList($v, $l['l']) : null;
            } elseif (in_array($l['t'], ['hostname', 'string'], true) && $k !== 'phone_numbers') {
                $m = null;
                for ($h = $v; str_contains($h, '.'); $h = substr($h, strpos($h, '.') + 1)) {
                    if (in_array($h, $l['l'], true)) { $m = $h; break; }
                }
            } else {
                $m = null;
            }
            if ($m) {
                $hit[$l['n']] = $m;
            }
        }
        if (!$hit) {
            $c->none('Não pertence a nenhuma das redes e serviços conhecidos da lista.');
            return;
        }
        $c->finding(['title' => 'Reconhecido: ' . implode(', ', array_keys($hit)), 'category' => 'contexto', 'assertion' => 'fact', 'url' => 'https://github.com/MISP/misp-warninglists',
            'description' => implode("\n", array_map(static fn ($k, $m) => "$k (entrada $m)", array_keys($hit), $hit)) . "\nEm serviços partilhados, o que acontece neste endereço pode ser de qualquer cliente. Não atribua a atividade ao dono da rede.", 'data' => ['listas' => $hit]]);
    }

    private function greynoise(CollectContext $c, string $ip): void
    {
        $r = $c->http->json("https://api.greynoise.io/v3/community/$ip", ['ttl' => 86400]);
        if (empty($r['noise']) && empty($r['riot'])) {
            $c->none('A GreyNoise não o viu a varrer a Internet.');
            return;
        }
        $class = ['malicious' => 'malicioso', 'benign' => 'benigno', 'unknown' => 'por classificar', 'suspicious' => 'suspeito'][$r['classification'] ?? 'unknown'] ?? 'por classificar';
        $c->finding(['title' => !empty($r['riot']) ? 'Serviço comum e legítimo: ' . ($r['name'] ?? '—') : "Varre a Internet, comportamento $class", 'category' => 'reputacao', 'assertion' => 'indication', 'severity' => ['malicious' => 'high', 'suspicious' => 'medium'][$r['classification'] ?? ''] ?? 'none', 'url' => $r['link'] ?? "https://viz.greynoise.io/ip/$ip",
            'description' => (!empty($r['riot']) ? 'Pertence a um serviço usado por muita gente, por isso é normal aparecer em registos.' : 'Este endereço contacta máquinas ao acaso em toda a Internet. Se aparece nos seus registos, provavelmente não é um ataque dirigido.') . "\nNome: " . ($r['name'] ?? 'desconhecido') . "\nVisto pela última vez: " . fmt_date($r['last_seen'] ?? null, 'd/m/Y'), 'data' => $r]);
    }

    private function isc(CollectContext $c, string $ip): void
    {
        $r = $c->http->json("https://isc.sans.edu/api/ip/$ip?json", ['ttl' => 43200])['ip'] ?? [];
        $n = (int) ($r['attacks'] ?? 0);
        if (!$n && empty($r['count'])) {
            $c->none('Sem ataques denunciados ao SANS ISC.');
            return;
        }
        $feeds = array_keys((array) ($r['threatfeeds'] ?? []));
        $c->finding(['title' => "Denunciado por $n alvos ao SANS ISC", 'category' => 'reputacao', 'assertion' => 'indication', 'severity' => $n >= 50 ? 'medium' : 'low', 'url' => "https://isc.sans.edu/ipinfo/$ip",
            'description' => (int) ($r['count'] ?? 0) . ' registos de tráfego indesejado, entre ' . fmt_date($r['mindate'] ?? null, 'd/m/Y') . ' e ' . fmt_date($r['maxdate'] ?? null, 'd/m/Y') . '.' . ($feeds ? "\nListas associadas: " . implode(', ', $feeds) : ''), 'data' => ['alvos' => $n, 'registos' => $r['count'] ?? 0, 'listas' => $feeds]]);
    }

    private function neighbours(CollectContext $c, string $ip): void
    {
        $t = trim($c->http->get("https://api.hackertarget.com/reverseiplookup/?q=$ip", ['ttl' => 86400])->body);
        if (stripos($t, 'API count exceeded') !== false) {
            throw new SourceException(SourceException::LIMIT, 'O HackerTarget atingiu o limite diário gratuito.');
        }
        $names = array_values(array_filter(preg_split('/\s+/', strtolower($t)), static fn ($x) => preg_match('/^(?:[a-z0-9_-]+\.)+[a-z]{2,}$/', $x)));
        if (!$names) {
            $c->none('Não são conhecidos sites neste endereço.');
            return;
        }
        $reg = array_values(array_unique(array_map(static fn ($n) => IndicatorParser::registrable($n), $names)));
        $shared = count($reg) > 5;
        $c->finding(['title' => count($reg) === 1 ? 'Servidor dedicado a 1 domínio' : count($reg) . ' domínios no mesmo servidor', 'category' => 'servicos', 'assertion' => 'fact', 'url' => "https://hackertarget.com/reverse-ip-lookup/",
            'description' => ($shared ? 'É um alojamento partilhado: estes sites não têm relação entre si só por usarem o mesmo servidor.' : 'Poucos sites partilham o servidor, o que pode indicar o mesmo dono. Confirme pelos contactos e pelo registo.') . "\n" . implode(', ', array_slice($reg, 0, 80)), 'data' => ['partilhado' => $shared, 'dominios' => array_slice($reg, 0, 300)]]);
    }
}
