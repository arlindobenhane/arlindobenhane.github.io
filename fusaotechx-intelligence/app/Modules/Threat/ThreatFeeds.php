<?php
declare(strict_types=1);

namespace App\Modules\Threat;

use App\Engines\{CollectContext, Collector};
use App\Services\{IndicatorParser, IntegrationManager};

final class ThreatFeeds extends Collector
{
    public const VARIANTS = ['virustotal' => 'VirusTotal', 'abuseipdb' => 'AbuseIPDB', 'otx' => 'AlienVault OTX', 'urlhaus' => 'URLhaus', 'threatfox' => 'ThreatFox', 'bazaar' => 'MalwareBazaar', 'safebrowsing' => 'Google Safe Browsing', 'openphish' => 'OpenPhish', 'shodan' => 'Shodan', 'censys' => 'Censys'];

    public function __construct(private string $variant)
    {
    }

    public function slug(): string { return 'threat.' . $this->variant; }
    public function module(): string { return 'threat'; }
    public function source(): string { return self::VARIANTS[$this->variant]; }

    public function collect(CollectContext $c): void
    {
        $this->{$this->variant}($c, $c->value);
    }

    private function link(CollectContext $c, string $threat, string $why, ?string $url): void
    {
        $c->relate($c->self(), $c->entity('threat', $threat), 'associado a', $why, $url, 'indication');
    }

    private function virustotal(CollectContext $c, string $v): void
    {
        $k = IntegrationManager::require('virustotal')['key'];
        [$path, $gui] = match ($c->type) {
            'url' => ['urls/' . rtrim(strtr(base64_encode($v), '+/', '-_'), '='), 'url/' . hash('sha256', $v)],
            'domain' => ["domains/$v", "domain/$v"],
            'ip' => ["ip_addresses/$v", "ip-address/$v"],
            default => ["files/$v", "file/$v"],
        };
        $a = $c->http->json("https://www.virustotal.com/api/v3/$path", ['integration' => 'virustotal', 'headers' => ['x-apikey' => $k]])['data']['attributes'] ?? [];
        $s = $a['last_analysis_stats'] ?? [];
        $bad = (int) ($s['malicious'] ?? 0);
        $sus = (int) ($s['suspicious'] ?? 0);
        $total = array_sum($s);
        $url = "https://www.virustotal.com/gui/$gui";
        $names = array_filter([$a['popular_threat_classification']['suggested_threat_label'] ?? null, $a['meaningful_name'] ?? null]);
        $c->finding(['title' => "$bad de $total motores assinalam como malicioso", 'category' => 'reputacao', 'assertion' => 'indication', 'severity' => $bad >= 5 ? 'high' : ($bad >= 2 ? 'medium' : ($bad + $sus > 0 ? 'low' : 'none')), 'url' => $url,
            'description' => "Suspeito: $sus. Reputação da comunidade: " . ($a['reputation'] ?? 0) . '. Última análise: ' . (isset($a['last_analysis_date']) ? date('d/m/Y', $a['last_analysis_date']) : '—') . '.' . ($names ? "\nIdentificação: " . implode(' · ', $names) : '') . ($bad === 1 ? "\nUma única deteção é frequentemente um falso positivo." : ''),
            'data' => ['estatisticas' => $s, 'categorias' => array_values(array_unique($a['categories'] ?? [])), 'etiquetas' => $a['tags'] ?? []]]);
        if (!empty($a['popular_threat_classification']['suggested_threat_label'])) {
            $this->link($c, $a['popular_threat_classification']['suggested_threat_label'], 'Designação de ameaça sugerida pelo VirusTotal.', $url);
        }
    }

    private function abuseipdb(CollectContext $c, string $v): void
    {
        $k = IntegrationManager::require('abuseipdb')['key'];
        $d = $c->http->json("https://api.abuseipdb.com/api/v2/check?maxAgeInDays=90&ipAddress=" . rawurlencode($v), ['integration' => 'abuseipdb', 'headers' => ['Key' => $k]])['data'];
        $s = (int) $d['abuseConfidenceScore'];
        $c->finding(['title' => "Índice de abuso: $s %", 'category' => 'reputacao', 'assertion' => 'indication', 'severity' => $s >= 75 ? 'high' : ($s >= 25 ? 'medium' : ($s > 0 ? 'low' : 'none')), 'url' => "https://www.abuseipdb.com/check/$v",
            'description' => "{$d['totalReports']} denúncias de " . ($d['numDistinctUsers'] ?? 0) . ' utilizadores nos últimos 90 dias. Uso: ' . ($d['usageType'] ?? '—') . '. Última: ' . fmt_date($d['lastReportedAt'] ?? null) . '.', 'data' => $d]);
    }

    private function otx(CollectContext $c, string $v): void
    {
        $k = IntegrationManager::require('otx')['key'];
        $o = ['integration' => 'otx', 'headers' => ['X-OTX-API-KEY' => $k], 'timeout' => 25];
        $t = match ($c->type) { 'domain' => 'domain', 'ip' => str_contains($v, ':') ? 'IPv6' : 'IPv4', 'url' => 'url', default => 'file' };
        $base = "https://otx.alienvault.com/api/v1/indicators/$t/" . rawurlencode($v);
        $gui = 'https://otx.alienvault.com/indicator/' . ($t === 'IPv4' || $t === 'IPv6' ? 'ip' : $t) . '/' . rawurlencode($v);
        $p = $c->http->json("$base/general", $o)['pulse_info'] ?? [];
        $n = (int) ($p['count'] ?? 0);
        if ($n) {
            $names = array_slice(array_column($p['pulses'] ?? [], 'name'), 0, 10);
            $fam = [];
            foreach ($p['pulses'] ?? [] as $x) {
                foreach ($x['malware_families'] ?? [] as $f) {
                    $fam[$f['display_name'] ?? ''] = true;
                }
                if (!empty($x['adversary'])) {
                    $fam[$x['adversary']] = true;
                }
            }
            unset($fam['']);
            $c->finding(['title' => "Referido em $n relatórios da comunidade", 'category' => 'ameaca', 'assertion' => 'indication', 'severity' => $n >= 10 ? 'medium' : 'low', 'url' => $gui,
                'description' => "Relatórios: " . implode('; ', $names) . ($fam ? "\nFamílias ou grupos: " . implode(', ', array_keys($fam)) : '') . "\nConteúdo comunitário: a presença não prova atividade maliciosa.", 'data' => ['relatorios' => $n, 'familias' => array_keys($fam)]]);
            foreach (array_slice(array_keys($fam), 0, 5) as $f) {
                $this->link($c, (string) $f, 'Mencionado em conjunto num relatório OTX.', $gui);
            }
        }
        if (in_array($t, ['domain', 'IPv4', 'IPv6'], true)) {
            $rows = array_slice($c->http->json("$base/passive_dns", $o)['passive_dns'] ?? [], 0, 60);
            if ($rows) {
                $c->finding(['title' => 'Histórico DNS: ' . count($rows) . ' observações', 'category' => 'historico', 'assertion' => 'fact', 'url' => $gui,
                    'description' => implode("\n", array_map(static fn ($r) => "{$r['hostname']} {$r['record_type']} {$r['address']} (" . fmt_date($r['first'] ?? null, 'd/m/Y') . ' – ' . fmt_date($r['last'] ?? null, 'd/m/Y') . ')', array_slice($rows, 0, 30))),
                    'data' => ['registos' => array_map(static fn ($r) => array_intersect_key($r, array_flip(['hostname', 'address', 'record_type', 'first', 'last'])), $rows)]]);
            }
        }
    }

    private function abusech(CollectContext $c, string $url, string $body, string $type = 'application/x-www-form-urlencoded'): array
    {
        $k = IntegrationManager::require('abusech')['key'];
        return $c->http->json($url, ['method' => 'POST', 'body' => $body, 'integration' => 'abusech', 'ttl' => 7200, 'headers' => ['Auth-Key' => $k, 'Content-Type' => $type]]);
    }

    private function urlhaus(CollectContext $c, string $v): void
    {
        $r = $c->type === 'url'
            ? $this->abusech($c, 'https://urlhaus-api.abuse.ch/v1/url/', http_build_query(['url' => $v]))
            : $this->abusech($c, 'https://urlhaus-api.abuse.ch/v1/host/', http_build_query(['host' => $v]));
        if (($r['query_status'] ?? '') !== 'ok') {
            $c->none('Não consta na URLhaus.');
            return;
        }
        $ref = $r['urlhaus_reference'] ?? null;
        $on = $c->type === 'url' ? ($r['url_status'] ?? '') === 'online' : (bool) array_filter($r['urls'] ?? [], static fn ($u) => ($u['url_status'] ?? '') === 'online');
        $n = $c->type === 'url' ? 1 : (int) ($r['url_count'] ?? count($r['urls'] ?? []));
        $c->finding(['title' => $c->type === 'url' ? 'URL de distribuição de malware' : "$n URLs maliciosos neste servidor", 'category' => 'ameaca', 'assertion' => 'indication', 'severity' => $on ? 'high' : 'medium', 'url' => $ref,
            'description' => 'Estado: ' . ($on ? 'ativo' : 'inativo') . '. ' . ($c->type === 'url' ? 'Ameaça: ' . ($r['threat'] ?? '—') . '. Etiquetas: ' . implode(', ', $r['tags'] ?? []) : 'Primeira observação: ' . ($r['firstseen'] ?? '—')), 'data' => ['ativo' => $on, 'etiquetas' => $r['tags'] ?? [], 'total' => $n]]);
        foreach (array_slice($r['tags'] ?? [], 0, 3) as $t) {
            $this->link($c, $t, 'Etiqueta atribuída pela URLhaus.', $ref);
        }
    }

    private function threatfox(CollectContext $c, string $v): void
    {
        $q = $c->type === 'hash' ? ['query' => 'search_hash', 'hash' => $v] : ['query' => 'search_ioc', 'search_term' => $v, 'exact_match' => $c->type !== 'ip'];
        $r = $this->abusech($c, 'https://threatfox-api.abuse.ch/api/v1/', to_json($q), 'application/json');
        if (($r['query_status'] ?? '') !== 'ok' || !is_array($r['data'] ?? null)) {
            $c->none('Não consta na ThreatFox.');
            return;
        }
        foreach (array_slice($r['data'], 0, 10) as $d) {
            $url = "https://threatfox.abuse.ch/ioc/{$d['id']}/";
            $c->finding(['title' => ($d['malware_printable'] ?? 'Malware') . ': ' . ($d['threat_type_desc'] ?? $d['threat_type'] ?? ''), 'category' => 'ameaca', 'assertion' => 'indication', 'severity' => (int) ($d['confidence_level'] ?? 0) >= 75 ? 'high' : 'medium', 'url' => $url,
                'description' => "Indicador: {$d['ioc']}\nConfiança: " . ($d['confidence_level'] ?? '—') . ' %. Primeira observação: ' . ($d['first_seen'] ?? '—'), 'data' => ['ioc' => $d['ioc'], 'malware' => $d['malware_printable'] ?? null, 'etiquetas' => $d['tags'] ?? []]]);
            $this->link($c, (string) ($d['malware_printable'] ?? 'Malware'), 'Associação registada na ThreatFox.', $url);
        }
    }

    private function bazaar(CollectContext $c, string $v): void
    {
        $r = $this->abusech($c, 'https://mb-api.abuse.ch/api/v1/', http_build_query(['query' => 'get_info', 'hash' => $v]));
        $d = $r['data'][0] ?? null;
        if (($r['query_status'] ?? '') !== 'ok' || !$d) {
            $c->none('Não consta na MalwareBazaar.');
            return;
        }
        $url = "https://bazaar.abuse.ch/sample/{$d['sha256_hash']}/";
        $c->finding(['title' => 'Amostra de malware: ' . ($d['signature'] ?? 'família não identificada'), 'category' => 'ameaca', 'assertion' => 'indication', 'severity' => 'high', 'url' => $url,
            'description' => 'Ficheiro: ' . ($d['file_name'] ?? '—') . '. Tipo: ' . ($d['file_type'] ?? '—') . '. Primeira observação: ' . ($d['first_seen'] ?? '—'), 'data' => ['sha256' => $d['sha256_hash'], 'familia' => $d['signature'] ?? null, 'etiquetas' => $d['tags'] ?? []]]);
        if (!empty($d['signature'])) {
            $this->link($c, $d['signature'], 'Família identificada na MalwareBazaar.', $url);
        }
    }

    private function safebrowsing(CollectContext $c, string $v): void
    {
        $k = IntegrationManager::require('safebrowsing')['key'];
        $urls = $c->type === 'url' ? [$v] : ["http://$v/", "https://$v/"];
        $r = $c->http->json('https://safebrowsing.googleapis.com/v4/threatMatches:find?key=' . rawurlencode($k), ['method' => 'POST', 'integration' => 'safebrowsing', 'ttl' => 1800, 'headers' => ['Content-Type' => 'application/json'], 'body' => to_json([
            'client' => ['clientId' => 'fusaotechx-intelligence', 'clientVersion' => config('app.version')],
            'threatInfo' => ['threatTypes' => ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'], 'platformTypes' => ['ANY_PLATFORM'], 'threatEntryTypes' => ['URL'], 'threatEntries' => array_map(static fn ($u) => ['url' => $u], $urls)],
        ])]);
        $types = array_values(array_unique(array_column($r['matches'] ?? [], 'threatType')));
        if (!$types) {
            $c->none('Não consta nas listas da Google neste momento.');
            return;
        }
        $pt = ['MALWARE' => 'malware', 'SOCIAL_ENGINEERING' => 'phishing ou engenharia social', 'UNWANTED_SOFTWARE' => 'software indesejado', 'POTENTIALLY_HARMFUL_APPLICATION' => 'aplicação nociva'];
        $c->finding(['title' => 'Bloqueado pela Google: ' . implode(', ', array_map(static fn ($t) => $pt[$t] ?? $t, $types)), 'category' => 'ameaca', 'assertion' => 'indication', 'severity' => 'high', 'url' => 'https://transparencyreport.google.com/safe-browsing/search?url=' . rawurlencode($v),
            'description' => 'Consta nas listas usadas pelo Chrome e outros browsers.', 'data' => ['tipos' => $types]]);
    }

    private function openphish(CollectContext $c, string $v): void
    {
        $url = 'https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt';
        $list = array_filter(array_map('trim', explode("\n", $c->http->get($url, ['ttl' => 7200])->body)));
        $dom = $c->type === 'domain' ? $v : ($c->type === 'email' ? substr(strrchr($v, '@'), 1) : null);
        $hits = array_values(array_filter($list, static function ($u) use ($dom, $v) {
            if ($dom === null) {
                return rtrim($u, '/') === rtrim($v, '/');
            }
            $h = strtolower((string) parse_url($u, PHP_URL_HOST));
            return $h === $dom || str_ends_with($h, ".$dom");
        }));
        if (!$hits) {
            $c->none('Não consta na lista atual de phishing (' . count($list) . ' endereços).');
            return;
        }
        $c->finding(['title' => 'Consta na lista de phishing OpenPhish', 'category' => 'ameaca', 'assertion' => 'indication', 'severity' => 'high', 'url' => $url, 'description' => implode("\n", array_slice($hits, 0, 20)), 'data' => ['enderecos' => array_slice($hits, 0, 50)]]);
        $this->link($c, 'Phishing (OpenPhish)', 'Endereço incluído na lista pública OpenPhish.', $url);
    }

    private function shodan(CollectContext $c, string $v): void
    {
        $k = IntegrationManager::require('shodan')['key'];
        $r = $c->http->json("https://api.shodan.io/shodan/host/$v?key=" . rawurlencode($k), ['integration' => 'shodan', 'timeout' => 25]);
        $svc = array_map(static fn ($d) => trim($d['port'] . '/' . ($d['transport'] ?? 'tcp') . ' ' . ($d['product'] ?? '') . ' ' . ($d['version'] ?? '')), $r['data'] ?? []);
        $c->finding(['title' => count($svc) . ' serviços observados', 'category' => 'servicos', 'assertion' => 'fact', 'url' => "https://www.shodan.io/host/$v", 'description' => implode("\n", $svc) . "\nSistema: " . ($r['os'] ?? '—') . '. Última observação: ' . ($r['last_update'] ?? '—'),
            'data' => ['servicos' => $svc, 'nomes' => $r['hostnames'] ?? [], 'org' => $r['org'] ?? null]]);
    }

    private function censys(CollectContext $c, string $v): void
    {
        $k = IntegrationManager::require('censys');
        $r = $c->http->json("https://api.platform.censys.io/v3/global/asset/host/$v" . (!empty($k['org']) ? '?organization_id=' . rawurlencode($k['org']) : ''), ['integration' => 'censys', 'headers' => ['Authorization' => 'Bearer ' . $k['token'], 'Accept' => 'application/vnd.censys.api.v3.host.v1+json']]);
        $h = $r['result']['resource'] ?? [];
        $svc = array_map(static fn ($s) => ($s['port'] ?? '?') . '/' . ($s['transport_protocol'] ?? 'tcp') . ' ' . ($s['protocol'] ?? ''), $h['services'] ?? []);
        if (!$svc) {
            $c->none('Sem serviços observados.');
            return;
        }
        $c->finding(['title' => count($svc) . ' serviços observados', 'category' => 'servicos', 'assertion' => 'fact', 'url' => "https://platform.censys.io/hosts/$v", 'description' => implode("\n", $svc), 'data' => ['servicos' => $svc]]);
    }
}
