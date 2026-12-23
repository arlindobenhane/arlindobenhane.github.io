<?php
declare(strict_types=1);

namespace App\Modules\Tools;

use App\Engines\{CollectContext, Collector};
use App\Services\IndicatorParser;

/** Lê a informação escondida num endereço: datas em identificadores, destino real e rastreio. Descodificadores adaptados do Unfurl (Apache-2.0). */
final class UrlDecoder extends Collector
{
    private const TRACK = ['utm_source' => 'site ou canal de origem', 'utm_medium' => 'tipo de ligação', 'utm_campaign' => 'campanha', 'utm_content' => 'elemento em que se clicou', 'utm_term' => 'palavras pesquisadas', 'gclid' => 'clique num anúncio Google', 'dclid' => 'clique num anúncio Google', 'fbclid' => 'clique a partir do Facebook ou Instagram', 'msclkid' => 'clique num anúncio Microsoft', 'igshid' => 'partilha do Instagram', 'igsh' => 'partilha do Instagram', 'ttclid' => 'clique num anúncio TikTok', 'twclid' => 'clique a partir do X', 'mc_eid' => 'destinatário de uma newsletter', 'mc_cid' => 'campanha de newsletter', 'yclid' => 'clique num anúncio Yandex', 'ref' => 'origem da visita', 'si' => 'partilha de um utilizador (YouTube ou Spotify)'];

    public function slug(): string { return 'url.decode'; }
    public function module(): string { return 'url'; }
    public function source(): string { return 'Unfurl: leitura do endereço'; }

    public function collect(CollectContext $c): void
    {
        [$lines, $target] = self::decode($c->value);
        if (!$lines) {
            $c->none('O endereço não contém datas, destinos nem códigos de rastreio reconhecíveis.');
            return;
        }
        $c->finding(['title' => 'O que o próprio endereço revela', 'category' => 'tecnico', 'assertion' => 'indication', 'description' => implode("\n", $lines) . "\nLido apenas a partir do texto do endereço, sem contactar o site.", 'data' => ['leitura' => $lines, 'destino' => $target]]);
        if ($target) {
            try {
                $t = IndicatorParser::normalize('url', $target)['value'];
                $c->relate($c->self(), $c->entity('url', $t), 'encaminha para', 'O endereço de destino está escrito dentro deste URL.');
                $c->discover('url', $t, 'Destino escrito no URL investigado');
            } catch (\InvalidArgumentException) {
            }
        }
    }

    /** @return array{0:string[],1:?string} */
    public static function decode(string $url): array
    {
        $host = preg_replace('/^(?:www|m|mobile)\./', '', strtolower((string) parse_url($url, PHP_URL_HOST)));
        $path = (string) parse_url($url, PHP_URL_PATH);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $q);
        $out = [];
        $target = null;
        $when = static function (string $what, float|int $ms) use (&$out): void {
            if ($ms > 1104537600000 && $ms < (time() + 86400) * 1000) {
                $out[] = "$what: " . date('d/m/Y H:i:s', intdiv((int) $ms, 1000)) . ' (hora de ' . config('app.timezone') . ')';
            }
        };
        $id = static fn (string $re) => preg_match($re, $path, $m) ? $m[1] : null;
        if (preg_match('/^(?:x|twitter)\.com$/', $host) && $n = $id('#/status(?:es)?/(\d{15,20})#')) {
            $when('Publicação no X feita em', ((int) $n >> 22) + 1288834974657);
        } elseif (preg_match('/(?:^|\.)discord(?:app)?\.com$/', $host) && preg_match_all('/\d{17,20}/', $path, $m)) {
            foreach (array_slice($m[0], 0, 3) as $i => $n) {
                $when(['Servidor Discord criado em', 'Canal Discord criado em', 'Mensagem Discord enviada em'][$i], ((int) $n >> 22) + 1420070400000);
            }
        } elseif (str_ends_with($host, 'tiktok.com') && $n = $id('#/(?:video|photo)/(\d{15,20})#')) {
            $when('Vídeo do TikTok carregado em', ((int) $n >> 32) * 1000);
        } elseif (str_ends_with($host, 'linkedin.com') && preg_match('/(?:activity|share|ugcPost)[-:](\d{19})/', rawurldecode($url), $m)) {
            $when('Publicação no LinkedIn feita em', (int) $m[1] >> 22);
        } elseif (str_ends_with($host, 'instagram.com') && $n = $id('#/(?:p|reel|tv)/([\w-]{11})#')) {
            $x = 0;
            foreach (str_split($n) as $ch) {
                $x = ($x << 6) | (int) strpos('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_', $ch);
            }
            $when('Publicação no Instagram feita em', ($x >> 23 & 0x1FFFFFFFFFF) + 1314220021721);
        } elseif ($n = $id('#^/@[\w.@-]+/(\d{17,19})$#')) {
            $when('Publicação no Mastodon feita em', (int) $n >> 16);
        }
        if (preg_match_all('/\b[0-9a-f]{8}-[0-9a-f]{4}-([17])[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b/i', $url, $m, PREG_SET_ORDER)) {
            foreach ($m as [$u, $v]) {
                $h = str_replace('-', '', $u);
                $when('Identificador criado em', $v === '7' ? hexdec(substr($h, 0, 12)) : (hexdec(substr($h, 13, 3) . substr($h, 8, 4) . substr($h, 0, 8)) - 122192928000000000) / 10000);
            }
        }
        foreach (['url', 'u', 'q', 'target', 'dest', 'destination', 'redirect', 'redirect_uri', 'redirect_url', 'return', 'returnurl', 'next', 'link', 'to', 'goto'] as $k) {
            foreach ($q as $qk => $v) {
                if (strtolower((string) $qk) !== $k || !is_string($v)) {
                    continue;
                }
                $raw = preg_match('#^https?://#i', $v) ? $v : (string) base64_decode(strtr($v, '-_', '+/'), true);
                if (!$target && preg_match('#^https?://[\x21-\x7e]+$#i', $raw)) {
                    $target = $raw;
                    $out[] = "Destino real escondido no endereço: $raw";
                }
            }
        }
        if (str_ends_with($host, 'google.com') || preg_match('/^google\.[a-z.]+$/', $host)) {
            if (!empty($q['q']) && is_string($q['q']) && $q['q'] !== $target) {
                $out[] = "Pesquisa feita no Google: {$q['q']}";
            }
            if (!empty($q['ei']) && is_string($q['ei']) && strlen($b = (string) base64_decode(strtr($q['ei'], '-_', '+/'))) >= 4) {
                $when('Sessão de pesquisa iniciada em', unpack('V', $b)[1] * 1000);
            }
            if (is_string($q['sxsrf'] ?? null) && preg_match('/:(\d{13})$/', $q['sxsrf'], $m)) {
                $when('Pesquisa feita em', (int) $m[1]);
            }
        }
        if (preg_match('/(?:^|\.)(?:youtube\.com|youtu\.be)$/', $host) && !empty($q['t']) && is_string($q['t'])) {
            $out[] = "Vídeo partilhado a partir do instante {$q['t']}";
        }
        foreach ($q as $k => $v) {
            $k = strtolower((string) $k);
            if (!is_string($v) || $v === '') {
                continue;
            }
            if (isset(self::TRACK[$k])) {
                $out[] = 'Rastreio, ' . self::TRACK[$k] . ": $k=" . excerpt($v, 60);
            } elseif (preg_match('/^1[0-9]{9}$/', $v)) {
                $when("Data no parâmetro $k", (int) $v * 1000);
            } elseif (preg_match('/^1[0-9]{12}$/', $v)) {
                $when("Data no parâmetro $k", (int) $v);
            } elseif (filter_var($v, FILTER_VALIDATE_EMAIL)) {
                $out[] = "Contém o email $v (comum em phishing dirigido e em newsletters)";
            }
        }
        if (str_starts_with($url, 'http') && parse_url($url, PHP_URL_USER)) {
            $out[] = 'Tem texto antes de "@" para disfarçar o verdadeiro site';
        }
        return [array_values(array_unique($out)), $target];
    }
}
