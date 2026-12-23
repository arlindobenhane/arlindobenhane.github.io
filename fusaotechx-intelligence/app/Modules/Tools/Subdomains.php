<?php
declare(strict_types=1);

namespace App\Modules\Tools;

use App\Engines\{CollectContext, Collector};
use App\Services\{IndicatorParser, OpenData, SourceException};

/**
 * Subdomínios: fontes passivas do Subfinder, nomes comuns ao estilo do dnsrecon e deteção de
 * subdomínios abandonados com a base can-i-take-over-xyz.
 */
final class Subdomains extends Collector
{
    public const VARIANTS = ['passive' => 'Subfinder: fontes passivas', 'common' => 'DNS: nomes comuns', 'abandoned' => 'can-i-take-over-xyz'];
    private const SOURCES = ['HackerTarget', 'AnubisDB', 'RapidDNS', 'THC', 'Subdomain Center', 'Hudson Rock'];
    private const COMMON = ['www', 'mail', 'webmail', 'smtp', 'imap', 'pop', 'mx', 'mx1', 'mx2', 'ns1', 'ns2', 'dns', 'ftp', 'sftp', 'ssh', 'vpn', 'remote', 'gateway', 'proxy', 'cpanel', 'whm', 'webdisk', 'autodiscover', 'autoconfig', 'admin', 'painel', 'portal', 'intranet', 'extranet', 'app', 'apps', 'api', 'dev', 'test', 'teste', 'staging', 'demo', 'beta', 'sandbox', 'old', 'novo', 'new', 'blog', 'news', 'noticias', 'loja', 'shop', 'store', 'pay', 'pagamentos', 'cdn', 'static', 'assets', 'img', 'media', 'files', 'docs', 'wiki', 'help', 'suporte', 'support', 'status', 'monitor', 'grafana', 'git', 'gitlab', 'jenkins', 'jira', 'db', 'mysql', 'phpmyadmin', 'backup', 'cloud', 'nextcloud', 'crm', 'erp', 'sso', 'login', 'auth', 'id', 'moodle', 'ead', 'elearning', 'biblioteca', 'rh', 'meet', 'chat', 'sip', 'voip', 'm', 'mobile'];
    private const SRV = ['_autodiscover._tcp' => 'Exchange / Outlook', '_sip._tls' => 'Telefonia SIP', '_sipfederationtls._tcp' => 'Microsoft Teams', '_xmpp-client._tcp' => 'Chat XMPP', '_caldav._tcp' => 'Calendário CalDAV', '_imaps._tcp' => 'IMAP', '_submission._tcp' => 'Envio de email', '_ldap._tcp' => 'Diretório LDAP', '_kerberos._tcp' => 'Kerberos', '_matrix._tcp' => 'Matrix'];

    public function __construct(private string $variant)
    {
    }

    public function slug(): string { return 'subdomains.' . $this->variant; }
    public function module(): string { return 'domain'; }
    public function source(): string { return self::VARIANTS[$this->variant]; }

    public function collect(CollectContext $c): void
    {
        $this->{$this->variant}($c, IndicatorParser::registrable($c->value));
    }

    /** @return array{0:array<string,string[]>,1:string[]} nome => fontes; fontes sem resposta */
    private static function gather(CollectContext $c, string $d): array
    {
        $names = [];
        $failed = [];
        foreach (self::SOURCES as $s) {
            try {
                $o = ['ttl' => 86400, 'timeout' => 15, 'max' => 4_000_000];
                $text = match ($s) {
                    'HackerTarget' => $c->http->get("https://api.hackertarget.com/hostsearch/?q=$d", $o)->body,
                    'AnubisDB' => $c->http->get("https://anubisdb.com/anubis/subdomains/$d", $o)->body,
                    'RapidDNS' => strip_tags(str_replace('<', ' <', $c->http->get("https://rapiddns.io/subdomain/$d?full=1", $o)->body)),
                    'THC' => $c->http->get('https://ip.thc.org/api/v1/lookup/subdomains', $o + ['method' => 'POST', 'headers' => ['Content-Type' => 'application/json'], 'body' => json_encode(['domain' => $d, 'page_state' => '', 'limit' => 1000])])->body,
                    'Subdomain Center' => $c->http->get("https://api.subdomain.center/?domain=$d", $o)->body,
                    'Hudson Rock' => stripslashes($c->http->get("https://cavalier.hudsonrock.com/api/json/v2/osint-tools/urls-by-domain?domain=$d", $o)->body),
                };
                preg_match_all('/(?<![\w.@-])((?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+' . preg_quote($d, '/') . ')(?![\w-])/i', $text, $m);
                foreach (array_unique(array_map('strtolower', $m[1])) as $n) {
                    $names[$n][] = $s;
                }
            } catch (SourceException $e) {
                if ($e->outcome !== SourceException::NO_RESULTS) {
                    $failed[] = $s;
                }
            }
        }
        ksort($names);
        return [$names, $failed];
    }

    private function passive(CollectContext $c, string $d): void
    {
        [$names, $failed] = self::gather($c, $d);
        if (!$names) {
            if (count($failed) === count(self::SOURCES)) {
                throw new SourceException(SourceException::UNAVAILABLE, 'Nenhuma das fontes de subdomínios respondeu.', true);
            }
            $c->none('Nenhum subdomínio conhecido nestas fontes.' . ($failed ? ' Sem resposta: ' . implode(', ', $failed) . '.' : ''));
            return;
        }
        $ips = $c->dns->bulk(array_slice(array_keys($names), 0, 150));
        $on = array_filter($ips, static fn ($v) => $v !== null && $v !== []);
        $off = array_filter($ips, static fn ($v) => $v === []);
        $used = array_count_values(array_merge(...array_values($names)));
        $lines = ["Ativos agora (" . count($on) . '):'];
        foreach (array_slice($on, 0, 60, true) as $n => $a) {
            $lines[] = "• $n → " . implode(', ', array_slice($a, 0, 3));
        }
        if ($off) {
            $lines[] = 'Já existiram, hoje não respondem (' . count($off) . '): ' . implode(', ', array_slice(array_keys($off), 0, 30));
        }
        $c->finding(['title' => plural(count($names), 'subdomínio', 'subdomínios') . " de $d, " . plural(count($on), 'ativo', 'ativos'), 'category' => 'subdominios', 'assertion' => 'fact', 'url' => "https://rapiddns.io/subdomain/$d",
            'description' => "Cada subdomínio é uma porta de entrada da organização: site, correio, área de administração.\n" . implode("\n", $lines) . ($failed ? "\nFontes sem resposta: " . implode(', ', $failed) . '.' : ''),
            'data' => ['total' => count($names), 'ativos' => array_map(static fn ($v) => implode(', ', $v), $on), 'inativos' => array_keys($off), 'fontes' => $used]]);
        $root = $c->entity('domain', $d);
        foreach (array_slice(array_keys($on), 0, 20) as $n) {
            if ($n !== $d) {
                $c->relate($root, $c->entity('domain', $n), 'subdomínio', "O nome $n consta em " . implode(', ', $names[$n]) . ' e resolve atualmente.', "https://rapiddns.io/subdomain/$d");
            }
        }
    }

    private function common(CollectContext $c, string $d): void
    {
        $probe = 'nao-existe-' . bin2hex(random_bytes(4)) . ".$d";
        $all = $c->dns->bulk([$probe, ...array_map(static fn ($n) => "$n.$d", self::COMMON)]);
        if ($all[$probe] === null) {
            throw new SourceException(SourceException::UNAVAILABLE, 'O serviço de DNS não respondeu.', true);
        }
        $wild = $all[$probe];
        unset($all[$probe]);
        $found = array_filter($all, static fn ($v) => $v && array_diff($v, $wild));
        $srv = [];
        foreach (array_filter($c->dns->bulk(array_map(static fn ($s) => "$s.$d", array_keys(self::SRV)), 'SRV')) as $n => $v) {
            $srv[self::SRV[substr($n, 0, -strlen($d) - 1)]] = $v[0];
        }
        if (!$found && !$srv) {
            $c->none($wild ? 'O domínio responde a qualquer subdomínio (wildcard): os nomes comuns não acrescentam informação.' : 'Nenhum dos ' . count(self::COMMON) . ' nomes comuns existe.');
            return;
        }
        $lines = [];
        foreach ($found as $n => $v) {
            $lines[] = "• $n → " . implode(', ', array_slice($v, 0, 3));
        }
        foreach ($srv as $n => $v) {
            $lines[] = "• Serviço anunciado: $n → $v";
        }
        $c->finding(['title' => plural(count($found), 'endereço habitual existe', 'endereços habituais existem') . ($srv ? ' e ' . plural(count($srv), 'serviço anunciado', 'serviços anunciados') : ''), 'category' => 'subdominios', 'assertion' => 'fact', 'source' => 'dns.google',
            'description' => 'De ' . count(self::COMMON) . " nomes que as organizações costumam usar (webmail, vpn, admin…), existem estes:\n" . implode("\n", $lines) . ($wild ? "\nO domínio responde a qualquer nome; só foram mantidos os que apontam para outro servidor." : ''),
            'data' => ['nomes' => $found, 'servicos' => $srv]]);
    }

    private function abandoned(CollectContext $c, string $d): void
    {
        [$names] = self::gather($c, $d);
        $names = array_slice(array_unique([...array_keys($names), "www.$d"]), 0, 150);
        $sus = [];
        foreach (array_filter($c->dns->bulk($names, 'CNAME')) as $n => $target) {
            foreach (OpenData::load('subdominios-abandonados') as $s) {
                foreach ($s['c'] as $suffix) {
                    if (str_ends_with($target[0], '.' . ltrim(strtolower($suffix), '.'))) {
                        $sus[$n] = [$target[0], $s];
                    }
                }
            }
        }
        $bad = [];
        foreach (array_slice($sus, 0, 25, true) as $n => [$t, $s]) {
            if ($s['n']) {
                $a = $c->dns->bulk([$t])[$t];
                $hit = $a === [];
            } else {
                try {
                    $hit = (bool) OpenData::match($s['f'], $c->http->get("http://$n/", ['accept' => [400, 403, 404, 410, 500, 502, 503], 'timeout' => 10, 'max' => 300_000])->body);
                } catch (SourceException) {
                    $hit = false;
                }
            }
            if ($hit) {
                $bad[$n] = "$n aponta para $t ({$s['s']}), que já não está atribuído";
            }
        }
        if (!$bad) {
            $c->none(count($names) . ' nomes verificados: nenhum aponta para um serviço abandonado.');
            return;
        }
        $c->finding(['title' => plural(count($bad), 'subdomínio pode ser tomado', 'subdomínios podem ser tomados') . ' por terceiros', 'category' => 'alerta', 'assertion' => 'indication', 'severity' => 'high', 'url' => 'https://github.com/EdOverflow/can-i-take-over-xyz',
            'description' => implode("\n", $bad) . "\nQuem registar esse serviço passa a publicar conteúdo em nome da organização. O responsável deve apagar o registo DNS. A plataforma não tentou tomar o subdomínio.", 'data' => ['subdominios' => $bad]]);
    }
}
