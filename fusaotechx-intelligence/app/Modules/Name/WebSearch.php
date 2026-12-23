<?php
declare(strict_types=1);

namespace App\Modules\Name;

use App\Engines\{CollectContext, Collector};
use App\Services\{IntegrationManager, SourceClient, SourceException};
use libphonenumber\{PhoneNumberFormat, PhoneNumberUtil};

/** Pesquisa web por SearXNG ou Brave, consoante o que estiver configurado. */
final class WebSearch extends Collector
{
    public const VARIANTS = ['search' => 'Pesquisa web', 'documents' => 'Pesquisa de documentos', 'images' => 'Pesquisa de imagens'];

    public function __construct(private string $variant)
    {
    }

    public function slug(): string { return 'web.' . $this->variant; }
    public function module(): string { return 'name'; }
    public function source(): string { return self::VARIANTS[$this->variant]; }

    public static function terms(string $type, string $value): string
    {
        if ($type === 'phone') {
            $u = PhoneNumberUtil::getInstance();
            $n = $u->parse($value);
            return implode(' OR ', array_unique(['"' . $value . '"', '"' . $u->format($n, PhoneNumberFormat::INTERNATIONAL) . '"', '"' . $u->format($n, PhoneNumberFormat::NATIONAL) . '"']));
        }
        return '"' . str_replace('"', '', $value) . '"';
    }

    public function collect(CollectContext $c): void
    {
        $q = self::terms($c->type, $c->value);
        if ($this->variant === 'documents') {
            $q .= ' filetype:pdf';
        }
        [$engine, $rows] = self::query($c->http, $q, $this->variant === 'images');
        $n = 0;
        foreach ($rows as $r) {
            $level = self::match($c->value, $r['title'] . ' ' . $r['text'], $r['url']);
            if ($level === null || ++$n > 25) {
                continue;
            }
            $c->finding(['title' => $r['title'] ?: $r['url'], 'category' => ['search' => 'pagina', 'documents' => 'documento', 'images' => 'imagem'][$this->variant], 'assertion' => 'unverified', 'url' => $r['url'], 'image' => $r['image'], 'match' => $level, 'source' => $engine,
                'description' => $r['text'], 'data' => ['site' => parse_url($r['url'], PHP_URL_HOST), 'consulta' => $q, 'data_publicacao' => $r['date']]]);
        }
    }

    /** Grau de correspondência entre o termo e o texto devolvido; null = irrelevante. */
    public static function match(string $needle, string $text, string $url = ''): ?string
    {
        $norm = static fn (string $s) => ' ' . trim((string) preg_replace('/[^a-z0-9]+/', ' ', strtolower(self::ascii($s)))) . ' ';
        $t = $norm($text);
        $n = $norm($needle);
        if (str_contains($t, $n)) {
            return 'Exata no título ou excerto';
        }
        $digits = preg_replace('/\D/', '', $needle);
        if (strlen($digits) >= 8 && str_contains(preg_replace('/\D/', '', $text), substr($digits, -9))) {
            return 'Número presente no texto';
        }
        if (str_contains($norm($url), $n)) {
            return 'Exata no endereço';
        }
        $words = array_filter(explode(' ', trim($n)), static fn ($w) => strlen($w) > 2);
        $hits = count(array_filter($words, static fn ($w) => str_contains($t, " $w ")));
        if ($words && $hits === count($words)) {
            return 'Todas as palavras, separadas';
        }
        return $hits > 0 ? 'Parcial' : null;
    }

    public static function ascii(string $s): string
    {
        if (class_exists(\Normalizer::class)) {
            return (string) preg_replace('/\p{Mn}/u', '', \Normalizer::normalize($s, \Normalizer::FORM_D) ?: $s);
        }
        return iconv('UTF-8', 'ASCII//TRANSLIT//IGNORE', $s) ?: $s;
    }

    /** @return array{0:string,1:array<int,array{title:string,url:string,text:string,image:?string,date:?string}>} */
    public static function query(SourceClient $http, string $q, bool $images = false): array
    {
        if (IntegrationManager::isConfigured('searxng')) {
            $base = rtrim(IntegrationManager::credentials('searxng')['url'], '/');
            $r = $http->json("$base/search?" . http_build_query(['q' => $q, 'format' => 'json', 'categories' => $images ? 'images' : 'general']), ['integration' => 'searxng', 'timeout' => 25]);
            return ['SearXNG', array_map(static fn ($x) => ['title' => $x['title'] ?? '', 'url' => $x['url'] ?? '', 'text' => $x['content'] ?? '', 'date' => $x['publishedDate'] ?? null,
                'image' => self::abs($x['thumbnail_src'] ?? $x['thumbnail'] ?? $x['img_src'] ?? null)], $r['results'] ?? [])];
        }
        if (IntegrationManager::isConfigured('brave')) {
            $key = IntegrationManager::credentials('brave')['key'];
            $r = $http->json('https://api.search.brave.com/res/v1/' . ($images ? 'images' : 'web') . '/search?' . http_build_query(['q' => $q, 'count' => 20]), ['integration' => 'brave', 'headers' => ['X-Subscription-Token' => $key]]);
            return ['Brave Search', array_map(static fn ($x) => ['title' => strip_tags($x['title'] ?? ''), 'url' => $x['url'] ?? '', 'text' => strip_tags(html_entity_decode($x['description'] ?? '')), 'date' => $x['page_age'] ?? null,
                'image' => self::abs($x['thumbnail']['src'] ?? null)], $images ? ($r['results'] ?? []) : ($r['web']['results'] ?? []))];
        }
        throw new SourceException(SourceException::NOT_CONFIGURED, 'Configure o SearXNG (gratuito) ou a Brave Search em Integrations para ativar a pesquisa web.');
    }

    private static function abs(?string $u): ?string
    {
        return $u && str_starts_with($u, '//') ? "https:$u" : $u;
    }
}
