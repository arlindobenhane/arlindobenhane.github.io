<?php
declare(strict_types=1);

namespace App\Modules\Username;

use App\Engines\{CollectContext, Collector};
use App\Services\{HttpResult, IndicatorParser, IntegrationManager, SourceException};

/** Perfis públicos por nome de utilizador, através de APIs ou feeds oficiais. Uma tarefa por plataforma. */
final class PlatformProfile extends Collector
{
    private array $def;

    public function __construct(private string $platform)
    {
        $this->def = self::platforms()[$platform];
    }

    public function slug(): string { return 'username.' . $this->platform; }
    public function module(): string { return 'username'; }
    public function source(): string { return $this->def['name']; }

    /**
     * api: URL ({u} = nome de utilizador) · parse: devolve null se não existir, ou [url, nome, bio, imagem, extra, ligações]
     * accept: códigos HTTP que nesta API significam "não existe"
     */
    public static function platforms(): array
    {
        $rss = static function (HttpResult $r, string $u, string $url): ?array {
            if (!str_contains($r->body, '<rss') || str_contains($r->body, '<!ENTITY')) {
                return null;
            }
            $x = @simplexml_load_string($r->body, options: LIBXML_NONET);
            if (!$x || !isset($x->channel)) {
                return null;
            }
            $items = [];
            foreach ($x->channel->item as $i) {
                $items[] = trim((string) $i->title) . ' (' . fmt_date((string) $i->pubDate, 'd/m/Y') . ')';
            }
            return ['url' => $url, 'name' => trim((string) $x->channel->title), 'bio' => strip_tags((string) $x->channel->description), 'image' => (string) ($x->channel->image->url ?? ''), 'extra' => ['publicacoes_recentes' => array_slice($items, 0, 10)]];
        };
        return [
            'github' => ['name' => 'GitHub', 'api' => 'https://api.github.com/users/{u}', 'headers' => static fn () => ($t = IntegrationManager::isConfigured('github') ? IntegrationManager::credentials('github')['token'] : null) ? ['Authorization' => "Bearer $t"] : [],
                'parse' => static fn (HttpResult $r) => ($j = $r->json()) ? ['url' => $j['html_url'], 'name' => $j['name'] ?? '', 'bio' => $j['bio'] ?? '', 'image' => $j['avatar_url'] ?? '',
                    'extra' => ['empresa' => $j['company'] ?? null, 'local_declarado' => $j['location'] ?? null, 'criado' => $j['created_at'] ?? null, 'repositorios' => $j['public_repos'] ?? null, 'email_publico' => $j['email'] ?? null],
                    'links' => array_filter([$j['blog'] ?? '', !empty($j['twitter_username']) ? 'https://x.com/' . $j['twitter_username'] : ''])] : null],
            'gitlab' => ['name' => 'GitLab', 'api' => 'https://gitlab.com/api/v4/users?username={u}',
                'parse' => static fn (HttpResult $r) => ($j = $r->json()[0] ?? null) ? ['url' => $j['web_url'], 'name' => $j['name'] ?? '', 'bio' => '', 'image' => $j['avatar_url'] ?? '', 'extra' => ['estado' => $j['state'] ?? null]] : null],
            'keybase' => ['name' => 'Keybase', 'api' => 'https://keybase.io/_/api/1.0/user/lookup.json?usernames={u}&fields=basics,profile,pictures,proofs_summary',
                'parse' => static function (HttpResult $r, string $u): ?array {
                    $j = $r->json()['them'][0] ?? null;
                    return $j ? ['url' => "https://keybase.io/$u", 'name' => $j['profile']['full_name'] ?? '', 'bio' => $j['profile']['bio'] ?? '', 'image' => $j['pictures']['primary']['url'] ?? '', 'extra' => ['local_declarado' => $j['profile']['location'] ?? null],
                        'proofs' => array_values(array_filter(array_map(static fn ($p) => $p['service_url'] ?? null, $j['proofs_summary']['all'] ?? [])))] : null;
                }],
            'mastodon' => ['name' => 'Mastodon (mastodon.social)', 'api' => 'https://mastodon.social/api/v1/accounts/lookup?acct={u}',
                'parse' => static fn (HttpResult $r) => ($j = $r->json()) && isset($j['url']) ? ['url' => $j['url'], 'name' => $j['display_name'] ?? '', 'bio' => strip_tags($j['note'] ?? ''), 'image' => $j['avatar_static'] ?? '', 'extra' => ['criado' => $j['created_at'] ?? null, 'seguidores' => $j['followers_count'] ?? null, 'publicacoes' => $j['statuses_count'] ?? null],
                    'links' => array_filter(array_map(static fn ($f) => preg_match('#href="(https?://[^"]+)"#', $f['value'] ?? '', $m) ? $m[1] : null, $j['fields'] ?? []))] : null],
            'bluesky' => ['name' => 'Bluesky', 'api' => 'https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={u}.bsky.social', 'accept' => [400], 'filter' => '/^[a-z0-9-]+$/i',
                'parse' => static fn (HttpResult $r) => ($j = $r->json()) && isset($j['handle']) ? ['url' => 'https://bsky.app/profile/' . $j['handle'], 'name' => $j['displayName'] ?? '', 'bio' => $j['description'] ?? '', 'image' => $j['avatar'] ?? '', 'extra' => ['criado' => $j['createdAt'] ?? null, 'seguidores' => $j['followersCount'] ?? null, 'publicacoes' => $j['postsCount'] ?? null]] : null],
            'tiktok' => ['name' => 'TikTok (oEmbed)', 'api' => 'https://www.tiktok.com/oembed?url=https://www.tiktok.com/@{u}', 'accept' => [400],
                'parse' => static fn (HttpResult $r, string $u) => ($j = $r->json()) && !empty($j['author_name']) ? ['url' => "https://www.tiktok.com/@$u", 'name' => $j['author_name'], 'bio' => $j['title'] ?? '', 'image' => $j['thumbnail_url'] ?? '', 'extra' => []] : null],
            'medium' => ['name' => 'Medium (RSS)', 'api' => 'https://medium.com/feed/@{u}', 'parse' => static fn (HttpResult $r, string $u) => $rss($r, $u, "https://medium.com/@$u")],
            'pinterest' => ['name' => 'Pinterest (RSS)', 'api' => 'https://www.pinterest.com/{u}/feed.rss', 'parse' => static fn (HttpResult $r, string $u) => $rss($r, $u, "https://www.pinterest.com/$u/")],
            'youtube' => ['name' => 'YouTube', 'integration' => 'youtube', 'api' => static fn (string $u, array $c) => "https://www.googleapis.com/youtube/v3/channels?part=snippet,statistics&forHandle=$u&key=" . rawurlencode($c['key']),
                'parse' => static fn (HttpResult $r) => ($j = $r->json()['items'][0] ?? null) ? ['url' => 'https://www.youtube.com/channel/' . $j['id'], 'name' => $j['snippet']['title'] ?? '', 'bio' => $j['snippet']['description'] ?? '', 'image' => $j['snippet']['thumbnails']['default']['url'] ?? '', 'extra' => ['criado' => $j['snippet']['publishedAt'] ?? null, 'pais_declarado' => $j['snippet']['country'] ?? null, 'videos' => $j['statistics']['videoCount'] ?? null]] : null],
            'stackoverflow' => ['name' => 'Stack Overflow', 'api' => 'https://api.stackexchange.com/2.3/users?order=desc&sort=reputation&inname={u}&site=stackoverflow&pagesize=30',
                'parse' => static function (HttpResult $r, string $u): ?array {
                    foreach ($r->json()['items'] ?? [] as $j) {
                        if (strcasecmp(html_entity_decode($j['display_name']), $u) === 0) {
                            return ['url' => $j['link'], 'name' => html_entity_decode($j['display_name']), 'bio' => '', 'image' => $j['profile_image'] ?? '', 'extra' => ['reputacao' => $j['reputation'] ?? null, 'criado' => date('c', $j['creation_date'] ?? 0)], 'match' => 'Nome público idêntico (não é único)'];
                        }
                    }
                    return null;
                }],
            'hackernews' => ['name' => 'Hacker News', 'api' => 'https://hacker-news.firebaseio.com/v0/user/{u}.json',
                'parse' => static fn (HttpResult $r, string $u) => is_array($j = json_decode($r->body, true)) ? ['url' => "https://news.ycombinator.com/user?id=$u", 'name' => $j['id'], 'bio' => strip_tags(html_entity_decode($j['about'] ?? '')), 'image' => '', 'extra' => ['karma' => $j['karma'] ?? null, 'criado' => date('c', $j['created'] ?? 0)]] : null],
            'devto' => ['name' => 'DEV Community', 'api' => 'https://dev.to/api/users/by_username?url={u}',
                'parse' => static fn (HttpResult $r) => ($j = $r->json()) && isset($j['username']) ? ['url' => 'https://dev.to/' . $j['username'], 'name' => $j['name'] ?? '', 'bio' => $j['summary'] ?? '', 'image' => $j['profile_image'] ?? '', 'extra' => ['local_declarado' => $j['location'] ?? null, 'criado' => $j['joined_at'] ?? null],
                    'links' => array_filter([$j['website_url'] ?? '', !empty($j['github_username']) ? 'https://github.com/' . $j['github_username'] : '', !empty($j['twitter_username']) ? 'https://x.com/' . $j['twitter_username'] : ''])] : null],
            'dockerhub' => ['name' => 'Docker Hub', 'api' => 'https://hub.docker.com/v2/users/{u}/', 'lower' => true,
                'parse' => static fn (HttpResult $r, string $u) => ($j = $r->json()) && isset($j['username']) ? ['url' => "https://hub.docker.com/u/$u", 'name' => $j['full_name'] ?? '', 'bio' => '', 'image' => $j['gravatar_url'] ?? '', 'extra' => ['empresa' => $j['company'] ?? null, 'local_declarado' => $j['location'] ?? null, 'criado' => $j['date_joined'] ?? null], 'links' => array_filter([$j['profile_url'] ?? ''])] : null],
            'codeberg' => ['name' => 'Codeberg', 'api' => 'https://codeberg.org/api/v1/users/{u}',
                'parse' => static fn (HttpResult $r) => ($j = $r->json()) && isset($j['login']) ? ['url' => 'https://codeberg.org/' . $j['login'], 'name' => $j['full_name'] ?? '', 'bio' => $j['description'] ?? '', 'image' => $j['avatar_url'] ?? '', 'extra' => ['local_declarado' => $j['location'] ?? null, 'criado' => $j['created'] ?? null], 'links' => array_filter([$j['website'] ?? ''])] : null],
        ];
    }

    public function collect(CollectContext $c): void
    {
        $u = !empty($this->def['lower']) ? strtolower($c->value) : $c->value;
        if (isset($this->def['filter']) && !preg_match($this->def['filter'], $u)) {
            $c->none('O formato deste nome de utilizador não é possível na plataforma.');
            return;
        }
        $o = ['ttl' => 21600, 'accept' => $this->def['accept'] ?? [], 'headers' => ['Accept' => 'application/json, application/rss+xml;q=0.9, */*;q=0.5'] + (isset($this->def['headers']) ? $this->def['headers']() : [])];
        $cred = [];
        if ($slug = $this->def['integration'] ?? null) {
            $cred = IntegrationManager::require($slug);
            $o['integration'] = $slug;
        }
        $url = is_callable($this->def['api']) ? $this->def['api'](rawurlencode($u), $cred) : str_replace('{u}', rawurlencode($u), $this->def['api']);
        $p = $this->def['parse']($c->http->get($url, $o), $u);
        if (!$p) {
            $c->none('Não existe perfil público com este nome de utilizador.');
            return;
        }
        self::record($c, $this->def['name'], $p);
    }

    public static function record(CollectContext $c, string $platform, array $p): void
    {
        $links = array_values(array_unique(array_map(static fn ($l) => preg_match('#^https?://#i', $l) ? $l : "https://$l", $p['links'] ?? [])));
        $extra = array_filter($p['extra'] ?? [], static fn ($v) => $v !== null && $v !== '' && $v !== []);
        $lines = [];
        foreach ($extra as $k => $v) {
            $v = is_array($v) ? implode('; ', $v) : (string) $v;
            $lines[] = ucfirst(strtr((string) $k, ['_' => ' ', 'publicacoes' => 'publicações', 'repositorios' => 'repositórios', 'reputacao' => 'reputação', 'email_publico' => 'email público', 'ultima' => 'última'])) . ': ' . (in_array($k, ['criado'], true) ? fmt_date($v, 'd/m/Y') : $v);
        }
        $c->finding(['title' => $platform . ': ' . ($p['name'] ?: $c->value), 'category' => 'perfil', 'assertion' => 'unverified', 'url' => $p['url'], 'image' => $p['image'] ?: null, 'match' => $p['match'] ?? 'Nome de utilizador idêntico',
            'description' => trim(excerpt($p['bio'], 600) . "\n" . implode("\n", $lines) . ($links ? "\nLigações publicadas: " . implode(', ', $links) : '')),
            'data' => ['plataforma' => $platform, 'username' => $c->value, 'nome_publico' => $p['name'], 'ligacoes' => $links] + $extra]);
        $e = $c->entity('profile', $p['url'], ['plataforma' => $platform, 'nome' => $p['name']]);
        $c->relate($c->self(), $e, 'nome de utilizador usado em', "Existe um perfil público com este nome de utilizador em $platform. Não prova que pertença ao alvo.", $p['url'], 'indication', $platform);
        foreach (array_slice($p['proofs'] ?? [], 0, 15) as $l) {
            $c->relate($e, $c->entity('profile', $l), 'prova criptográfica', 'O titular publicou no Keybase uma prova assinada de que controla esta conta.', $p['url'], 'fact', $platform);
        }
        foreach (array_slice($links, 0, 10) as $l) {
            try {
                $l = IndicatorParser::normalize('url', $l)['value'];
                $c->relate($e, $c->entity('url', $l), 'publica ligação', "O perfil em $platform apresenta esta ligação.", $p['url'], 'fact', $platform);
            } catch (\InvalidArgumentException) {
            }
        }
        if (!empty($p['extra']['email_publico'])) {
            $c->relate($e, $c->entity('email', strtolower($p['extra']['email_publico'])), 'publica contacto', "O perfil em $platform publica este email.", $p['url'], 'fact', $platform);
        }
    }
}
