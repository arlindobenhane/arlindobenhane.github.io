<?php
/* Integrações com credenciais. Nenhuma é obrigatória. 'test' faz sempre um pedido real, sem cache. */
use App\Services\SourceClient;

$opt = static fn (array $h = [], string $slug = '') => ['headers' => $h, 'ttl' => 0, 'timeout' => 15];

return [
    'searxng' => [
        'name' => 'SearXNG', 'group' => 'Pesquisa web', 'free' => true,
        'about' => 'Metamotor de pesquisa open-source. Indique uma instância com formato JSON ativo; instale a sua própria ou peça autorização ao operador.',
        'signup' => 'https://docs.searxng.org/', 'daily_limit' => null,
        'fields' => ['url' => ['label' => 'URL da instância', 'type' => 'url']],
        'test' => static function (array $c, SourceClient $h) use ($opt) {
            $r = $h->json(rtrim($c['url'], '/') . '/search?' . http_build_query(['q' => 'Maputo', 'format' => 'json']), $opt());
            return 'Ligação confirmada: ' . count($r['results'] ?? []) . ' resultados de teste.';
        },
    ],
    'brave' => [
        'name' => 'Brave Search API', 'group' => 'Pesquisa web', 'free' => false,
        'about' => 'Índice de pesquisa independente. Inclui crédito mensal, mas pode exigir cartão. Opcional.',
        'signup' => 'https://brave.com/search/api/', 'daily_limit' => 30,
        'fields' => ['key' => ['label' => 'Chave da API', 'type' => 'secret']],
        'test' => static function (array $c, SourceClient $h) use ($opt) {
            $h->json('https://api.search.brave.com/res/v1/web/search?q=Maputo&count=1', $opt(['X-Subscription-Token' => $c['key']]));
            return 'Chave válida.';
        },
    ],
    'virustotal' => [
        'name' => 'VirusTotal', 'group' => 'Análise de ameaças', 'free' => true,
        'about' => 'Reputação de URLs, domínios, IPs e hashes. A chave pública é gratuita e destina-se a uso não comercial: confirme os termos.',
        'signup' => 'https://www.virustotal.com/gui/my-apikey', 'daily_limit' => 500,
        'fields' => ['key' => ['label' => 'Chave da API', 'type' => 'secret']],
        'test' => static function (array $c, SourceClient $h) use ($opt) {
            $h->json('https://www.virustotal.com/api/v3/domains/example.com', $opt(['x-apikey' => $c['key']]));
            return 'Chave válida.';
        },
    ],
    'abuseipdb' => [
        'name' => 'AbuseIPDB', 'group' => 'Análise de ameaças', 'free' => true,
        'about' => 'Denúncias de abuso por endereço IP.',
        'signup' => 'https://www.abuseipdb.com/account/api', 'daily_limit' => 1000,
        'fields' => ['key' => ['label' => 'Chave da API', 'type' => 'secret']],
        'test' => static function (array $c, SourceClient $h) use ($opt) {
            $h->json('https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.8.8', $opt(['Key' => $c['key']]));
            return 'Chave válida.';
        },
    ],
    'otx' => [
        'name' => 'AlienVault OTX', 'group' => 'Análise de ameaças', 'free' => true,
        'about' => 'Campanhas partilhadas pela comunidade (pulses) e histórico DNS passivo.',
        'signup' => 'https://otx.alienvault.com/api', 'daily_limit' => null,
        'fields' => ['key' => ['label' => 'OTX Key', 'type' => 'secret']],
        'test' => static function (array $c, SourceClient $h) use ($opt) {
            $r = $h->json('https://otx.alienvault.com/api/v1/users/me', $opt(['X-OTX-API-KEY' => $c['key']]));
            return isset($r['username']) ? 'Chave válida.' : 'Ligação confirmada.';
        },
    ],
    'abusech' => [
        'name' => 'abuse.ch (URLhaus · ThreatFox · MalwareBazaar)', 'group' => 'Análise de ameaças', 'free' => true,
        'about' => 'Uma única chave gratuita dá acesso às três bases de URLs maliciosos, indicadores e amostras.',
        'signup' => 'https://auth.abuse.ch/', 'daily_limit' => null,
        'fields' => ['key' => ['label' => 'Auth-Key', 'type' => 'secret']],
        'test' => static function (array $c, SourceClient $h) use ($opt) {
            $h->json('https://urlhaus-api.abuse.ch/v1/host/', $opt(['Auth-Key' => $c['key'], 'Content-Type' => 'application/x-www-form-urlencoded']) + ['method' => 'POST', 'body' => 'host=example.com']);
            return 'Chave válida.';
        },
    ],
    'safebrowsing' => [
        'name' => 'Google Safe Browsing', 'group' => 'Análise de ameaças', 'free' => true,
        'about' => 'Listas de phishing e malware da Google. Gratuita para uso não comercial; para uso comercial a Google indica a Web Risk API.',
        'signup' => 'https://developers.google.com/safe-browsing/v4/get-started', 'daily_limit' => 5000,
        'fields' => ['key' => ['label' => 'Chave da API', 'type' => 'secret']],
        'test' => static function (array $c, SourceClient $h) use ($opt) {
            $h->json('https://safebrowsing.googleapis.com/v4/threatLists?key=' . rawurlencode($c['key']), $opt());
            return 'Chave válida.';
        },
    ],
    'shodan' => [
        'name' => 'Shodan', 'group' => 'Análise de ameaças', 'free' => true,
        'about' => 'Serviços expostos. Contas gratuitas têm acesso limitado; sem chave é usada a base pública InternetDB.',
        'signup' => 'https://account.shodan.io/', 'daily_limit' => 100,
        'fields' => ['key' => ['label' => 'Chave da API', 'type' => 'secret']],
        'test' => static function (array $c, SourceClient $h) use ($opt) {
            $r = $h->json('https://api.shodan.io/api-info?key=' . rawurlencode($c['key']), $opt());
            return 'Chave válida. Plano: ' . ($r['plan'] ?? 'desconhecido') . '.';
        },
    ],
    'censys' => [
        'name' => 'Censys', 'group' => 'Análise de ameaças', 'free' => true,
        'about' => 'Censys Platform API v3 (Personal Access Token). O acesso das contas gratuitas depende do plano; use o teste de ligação para confirmar.',
        'signup' => 'https://docs.censys.com/docs/platform-api', 'daily_limit' => 50,
        'fields' => ['token' => ['label' => 'Token de acesso pessoal', 'type' => 'secret'], 'org' => ['label' => 'ID da organização (opcional)', 'type' => 'text', 'optional' => true]],
        'test' => static function (array $c, SourceClient $h) use ($opt) {
            $h->json('https://api.platform.censys.io/v3/global/asset/host/8.8.8.8' . (!empty($c['org']) ? '?organization_id=' . rawurlencode($c['org']) : ''), $opt(['Authorization' => 'Bearer ' . $c['token']]));
            return 'Token válido.';
        },
    ],
    'youtube' => [
        'name' => 'YouTube Data API', 'group' => 'Presença digital', 'free' => true,
        'about' => 'Canais públicos por identificador (@handle).',
        'signup' => 'https://console.cloud.google.com/apis/library/youtube.googleapis.com', 'daily_limit' => 1000,
        'fields' => ['key' => ['label' => 'Chave da API', 'type' => 'secret']],
        'test' => static function (array $c, SourceClient $h) use ($opt) {
            $h->json('https://www.googleapis.com/youtube/v3/channels?part=id&forHandle=YouTube&key=' . rawurlencode($c['key']), $opt());
            return 'Chave válida.';
        },
    ],
    'reddit' => [
        'name' => 'Reddit', 'group' => 'Presença digital', 'free' => true,
        'about' => 'Perfis públicos pela API oficial. Requer uma aplicação aprovada pelo Reddit.',
        'signup' => 'https://www.reddit.com/prefs/apps', 'daily_limit' => 500,
        'fields' => ['id' => ['label' => 'ID do cliente (Client ID)', 'type' => 'text'], 'secret' => ['label' => 'Segredo do cliente (Client Secret)', 'type' => 'secret']],
        'test' => static function (array $c, SourceClient $h) {
            \App\Modules\Username\RedditProfile::token($c, $h);
            return 'Credenciais válidas.';
        },
    ],
    'github' => [
        'name' => 'GitHub', 'optional' => true, 'group' => 'Presença digital', 'free' => true,
        'about' => 'Opcional: a API funciona sem token até 60 pedidos por hora; com token sobe para 5000.',
        'signup' => 'https://github.com/settings/tokens', 'daily_limit' => null,
        'fields' => ['token' => ['label' => 'Token (sem permissões)', 'type' => 'secret']],
        'test' => static function (array $c, SourceClient $h) use ($opt) {
            $r = $h->json('https://api.github.com/rate_limit', $opt(['Authorization' => 'Bearer ' . $c['token']]));
            return 'Token válido. Restam ' . ($r['resources']['core']['remaining'] ?? '?') . ' pedidos nesta hora.';
        },
    ],
];
