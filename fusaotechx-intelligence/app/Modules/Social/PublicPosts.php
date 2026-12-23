<?php
declare(strict_types=1);

namespace App\Modules\Social;

use App\Engines\{CollectContext, Collector};
use App\Services\SourceException;

/** Atividade pública em redes com API aberta: ritmo, hashtags e ligações partilhadas. */
final class PublicPosts extends Collector
{
    public function __construct(private string $network)
    {
    }

    public function slug(): string { return 'social.' . $this->network; }
    public function module(): string { return 'social'; }
    public function source(): string { return $this->network === 'bluesky' ? 'Bluesky (publicações)' : 'Mastodon (publicações)'; }

    public function collect(CollectContext $c): void
    {
        [$posts, $url] = $this->{$this->network}($c);
        if (!$posts) {
            $c->none('Sem publicações públicas.');
            return;
        }
        $tags = [];
        $links = [];
        $hours = array_fill(0, 24, 0);
        foreach ($posts as $p) {
            foreach ($p['tags'] as $t) {
                $tags[mb_strtolower($t)] = ($tags[mb_strtolower($t)] ?? 0) + 1;
            }
            foreach ($p['links'] as $l) {
                $h = preg_replace('/^www\./', '', (string) parse_url($l, PHP_URL_HOST));
                $links[$h] = ($links[$h] ?? 0) + 1;
            }
            $hours[(int) date('G', strtotime($p['date']))]++;
            $c->finding(['title' => excerpt($p['text'], 120) ?: '(sem texto)', 'category' => 'publicacao', 'assertion' => 'unverified', 'url' => $p['url'], 'image' => $p['image'], 'match' => 'Nome de utilizador idêntico',
                'description' => $p['text'] . "\nPublicado em " . fmt_date($p['date']), 'data' => ['data' => $p['date'], 'hashtags' => $p['tags'], 'ligacoes' => $p['links']]]);
        }
        arsort($tags);
        arsort($links);
        $dates = array_column($posts, 'date');
        $c->finding(['title' => 'Resumo da atividade pública', 'category' => 'atividade', 'assertion' => 'fact', 'url' => $url,
            'description' => count($posts) . ' publicações analisadas, de ' . fmt_date(min($dates), 'd/m/Y') . ' a ' . fmt_date(max($dates), 'd/m/Y')
                . "\nHashtags: " . (implode(', ', array_map(static fn ($k, $v) => "#$k ($v)", array_keys(array_slice($tags, 0, 12)), array_slice($tags, 0, 12))) ?: '—')
                . "\nSites partilhados: " . (implode(', ', array_map(static fn ($k, $v) => "$k ($v)", array_keys(array_slice($links, 0, 10)), array_slice($links, 0, 10))) ?: '—'),
            'data' => ['hashtags' => $tags, 'sites' => $links, 'por_hora' => $hours]]);
    }

    private function bluesky(CollectContext $c): array
    {
        if (!preg_match('/^[a-z0-9-]+$/i', $c->value)) {
            return [[], null];
        }
        $handle = strtolower($c->value) . '.bsky.social';
        $r = $c->http->json("https://public.api.bsky.app/xrpc/app.bsky.feed.getAuthorFeed?actor=$handle&limit=30&filter=posts_no_replies", ['accept' => [400]]);
        $out = [];
        foreach ($r['feed'] ?? [] as $f) {
            $p = $f['post'];
            if (isset($f['reason'])) {
                continue; // republicação de terceiros
            }
            $tags = $links = [];
            foreach ($p['record']['facets'] ?? [] as $fc) {
                foreach ($fc['features'] ?? [] as $ft) {
                    if (isset($ft['tag'])) { $tags[] = $ft['tag']; }
                    if (isset($ft['uri'])) { $links[] = $ft['uri']; }
                }
            }
            $out[] = ['text' => $p['record']['text'] ?? '', 'date' => $p['record']['createdAt'] ?? $p['indexedAt'], 'url' => "https://bsky.app/profile/$handle/post/" . basename($p['uri']), 'tags' => $tags, 'links' => $links, 'image' => $p['embed']['images'][0]['thumb'] ?? null];
        }
        return [array_slice($out, 0, 20), "https://bsky.app/profile/$handle"];
    }

    private function mastodon(CollectContext $c): array
    {
        $a = $c->http->json('https://mastodon.social/api/v1/accounts/lookup?acct=' . rawurlencode($c->value));
        if (empty($a['id'])) {
            throw new SourceException(SourceException::NO_RESULTS, 'Não existe conta com este nome de utilizador.');
        }
        $out = [];
        foreach ($c->http->json("https://mastodon.social/api/v1/accounts/{$a['id']}/statuses?limit=20&exclude_reblogs=true&exclude_replies=true") as $s) {
            $links = [];
            preg_match_all('#href="(https?://[^"]+)"#', $s['content'] ?? '', $m);
            foreach ($m[1] as $l) {
                if (parse_url($l, PHP_URL_HOST) !== 'mastodon.social') {
                    $links[] = html_entity_decode($l);
                }
            }
            $out[] = ['text' => html_entity_decode(strip_tags(str_replace(['</p>', '<br />', '<br>'], "\n", $s['content'] ?? ''))), 'date' => $s['created_at'], 'url' => $s['url'], 'tags' => array_column($s['tags'] ?? [], 'name'), 'links' => $links, 'image' => $s['media_attachments'][0]['preview_url'] ?? null];
        }
        return [$out, $a['url'] ?? null];
    }
}
