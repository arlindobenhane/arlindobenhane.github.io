<?php
declare(strict_types=1);

namespace App\Modules\Username;

use App\Engines\{CollectContext, Collector};
use App\Services\{IntegrationManager, SourceClient, SourceException};

final class RedditProfile extends Collector
{
    public function slug(): string { return 'username.reddit'; }
    public function module(): string { return 'username'; }
    public function source(): string { return 'Reddit'; }

    public static function token(array $cred, SourceClient $http): string
    {
        $r = $http->json('https://www.reddit.com/api/v1/access_token', ['method' => 'POST', 'body' => 'grant_type=client_credentials', 'ttl' => 0,
            'headers' => ['Authorization' => 'Basic ' . base64_encode($cred['id'] . ':' . $cred['secret']), 'Content-Type' => 'application/x-www-form-urlencoded']]);
        return $r['access_token'] ?? throw new SourceException(SourceException::UNAVAILABLE, 'O Reddit recusou as credenciais.');
    }

    public function collect(CollectContext $c): void
    {
        $token = self::token(IntegrationManager::require('reddit'), $c->http);
        $j = $c->http->json("https://oauth.reddit.com/user/{$c->value}/about", ['integration' => 'reddit', 'headers' => ['Authorization' => "Bearer $token"]])['data'] ?? null;
        if (!$j || !empty($j['is_suspended'])) {
            $c->none($j ? 'A conta existe mas está suspensa.' : 'Sem perfil.');
            return;
        }
        PlatformProfile::record($c, 'Reddit', ['url' => "https://www.reddit.com/user/{$c->value}/", 'name' => $j['subreddit']['title'] ?? '', 'bio' => $j['subreddit']['public_description'] ?? '', 'image' => html_entity_decode($j['icon_img'] ?? ''),
            'extra' => ['criado' => date('c', (int) ($j['created_utc'] ?? 0)), 'karma' => $j['total_karma'] ?? null]]);
    }
}
