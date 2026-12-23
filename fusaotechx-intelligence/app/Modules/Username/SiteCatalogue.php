<?php
declare(strict_types=1);

namespace App\Modules\Username;

use App\Core\DB;
use App\Engines\{CollectContext, Collector};
use App\Services\{HttpResult, IndicatorParser, OpenData};

/**
 * Procura o nome de utilizador em mais de mil sites, com os catálogos WhatsMyName, Sherlock e Maigret.
 * O trabalho é dividido em lotes. Cada resposta positiva é confirmada com um nome inventado: se o site
 * também "encontrar" esse nome, responde o mesmo a tudo e é ignorado.
 */
final class SiteCatalogue extends Collector
{
    public const BATCHES = 18;

    public function __construct(private int $batch)
    {
    }

    public function slug(): string { return "username.sites{$this->batch}"; }
    public function module(): string { return 'username'; }
    public function source(): string { return 'Catálogos WhatsMyName, Sherlock e Maigret'; }

    /** @return array<int,array> */
    public static function sites(): array
    {
        return array_merge(OpenData::load('nomes-whatsmyname'), OpenData::load('nomes-sherlock-maigret'));
    }

    public function collect(CollectContext $c): void
    {
        $sites = array_values(array_filter(self::sites(), fn ($i) => $i % self::BATCHES === $this->batch - 1, ARRAY_FILTER_USE_KEY));
        $sites = array_filter($sites, static fn ($s) => empty($s['r']) || OpenData::match($s['r'], $c->value, 'u') !== null);
        [$hits, $silent] = $this->probe($c, $sites, $c->value);
        if ($hits) {
            $fake = 'q' . substr(preg_replace('/[^a-z]/', '', base_convert(bin2hex(random_bytes(12)), 16, 36)) . 'zxkvwqjh', 0, 9) . random_int(10, 99);
            [$false] = $this->probe($c, $hits, $fake);
            $hits = array_diff_key($hits, $false);
        }
        $byCat = [];
        foreach ($hits as $s) {
            $byCat[$s['c']][$s['n']] = [self::url($s['p'] ?? $s['u'], $c->value, $s), $s['s']];
        }
        foreach ($byCat as $cat => $found) {
            $this->merge($c, $cat, $found);
        }
        $n = count($sites);
        $c->message = "$n sites consultados: " . count($hits) . ' com página, ' . ($n - count($hits) - $silent) . " sem página, $silent sem resposta conclusiva.";
        if (!$hits) {
            $c->none($c->message);
        }
    }

    /** @return array{0:array,1:int} sites onde o nome existe e número de respostas inconclusivas */
    private function probe(CollectContext $c, array $sites, string $name): array
    {
        $req = [];
        foreach ($sites as $k => $s) {
            $req[$k] = [self::url($s['u'], $name, $s), ($s['h'] ?? []) + ['Accept' => 'text/html,application/json;q=0.9,*/*;q=0.5', 'Accept-Language' => 'en,pt;q=0.8']];
        }
        $res = $c->http->multi($req);
        // Um redirecionamento dentro do mesmo site (www, barra final) é seguido uma vez.
        $again = [];
        foreach ($res as $k => $r) {
            if ($r && in_array($r->status, [301, 302, 307, 308], true) && in_array($sites[$k]['k'], ['codigo', 'texto'], true) && !empty($r->headers['location'])) {
                $to = \App\Services\SourceClient::absolute($r->url, $r->headers['location']);
                if (self::site($to) === self::site($r->url) && stripos(rawurldecode($to), $name) !== false) {
                    $again[$k] = [$to, $req[$k][1]];
                }
            }
        }
        foreach ($again ? $c->http->multi($again) : [] as $k => $r) {
            $res[$k] = $r;
        }
        $hits = [];
        $silent = 0;
        foreach ($res as $k => $r) {
            $v = $r ? self::verdict($sites[$k], $r) : null;
            if ($v === null) {
                $silent++;
            } elseif ($v) {
                $hits[$k] = $sites[$k];
            }
        }
        return [$hits, $silent];
    }

    /** true = existe página; false = não existe; null = inconclusivo (bloqueio, limite ou erro do site). */
    public static function verdict(array $s, HttpResult $r): ?bool
    {
        $has = static function (?array $needles) use ($r): bool {
            foreach ($needles ?? [] as $n) {
                if ($n !== '' && str_contains($r->body, $n)) {
                    return true;
                }
            }
            return false;
        };
        if ($s['k'] === 'par') {
            if ($r->status === $s['ec'] && $has($s['es'])) {
                return true;
            }
            return $r->status === ($s['mc'] ?? 0) || $r->status === 404 || $has($s['ms'] ?? null) ? false : null;
        }
        if (in_array($r->status, [401, 403, 429], true) || $r->status >= 500 || preg_match('/just a moment\.\.\.|cf-challenge|captcha-delivery|verify you are human/i', substr($r->body, 0, 6000))) {
            return null;
        }
        if ($r->status < 200 || $r->status >= 300) {
            return false;
        }
        return match ($s['k']) {
            'texto' => !$has($s['ms'] ?? null) && (empty($s['es']) || $has($s['es'])),
            default => true,
        };
    }

    private static function url(string $template, string $name, array $s): string
    {
        return str_replace('{account}', rawurlencode(empty($s['x']) ? $name : str_replace(str_split($s['x']), '', $name)), $template);
    }

    private static function site(string $url): string
    {
        return IndicatorParser::registrable(strtolower((string) parse_url($url, PHP_URL_HOST)));
    }

    /** Os lotes correm em separado; os achados da mesma categoria juntam-se num único resultado. */
    private function merge(CollectContext $c, string $cat, array $found): void
    {
        $lock = 'ftxi_sites_' . $c->indicator['id'];
        DB::val('SELECT GET_LOCK(?, 10)', [$lock]);
        try {
            $title = "$cat: páginas com o nome {$c->value}";
            $old = json_decode((string) DB::val("SELECT data FROM findings WHERE indicator_id = ? AND category = 'presenca' AND title = ?", [$c->indicator['id'], mb_substr($title, 0, 255)]), true) ?: [];
            $links = $old['ligacoes'] ?? [];
            $from = $old['catalogos'] ?? [];
            foreach ($found as $n => [$url, $by]) {
                $links[$n] = $url;
                $from[$by] = true;
            }
            ksort($links, SORT_NATURAL | SORT_FLAG_CASE);
            $k = count($links);
            $c->finding(['title' => $title, 'category' => 'presenca', 'key' => 'username.sites', 'assertion' => 'unverified', 'match' => 'Nome de utilizador idêntico',
                'description' => ($k === 1 ? 'Encontrada 1 página' : "Encontradas $k páginas") . ' com exatamente este nome. Abra cada uma e compare fotografia, texto e datas: nomes iguais podem pertencer a pessoas diferentes.',
                'data' => ['total' => $k, 'ligacoes' => $links, 'catalogos' => $from]]);
        } finally {
            DB::val('SELECT RELEASE_LOCK(?)', [$lock]);
        }
    }
}
