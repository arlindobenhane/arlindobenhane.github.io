<?php
declare(strict_types=1);

namespace App\Modules\Tools;

use App\Engines\{CollectContext, Collector};
use App\Services\{IndicatorParser, SourceException};

/** Domínios parecidos com o investigado. Algoritmos e tabelas adaptados do dnstwist (Apache-2.0). */
final class Lookalikes extends Collector
{
    private const LIMIT = 360;
    private const GLYPHS = ['0' => ['o'], '1' => ['l', 'i'], '3' => ['8'], '6' => ['9'], '8' => ['3'], '9' => ['6'], 'b' => ['d', 'lb', 'ḃ'], 'c' => ['e', 'ç'], 'd' => ['b', 'cl', 'đ'], 'e' => ['c', 'é', 'ė'], 'g' => ['q', 'ġ'], 'h' => ['lh', 'ħ'], 'i' => ['1', 'l', 'í', 'ı'], 'k' => ['lc', 'ķ'], 'l' => ['1', 'i', 'ł'], 'm' => ['n', 'nn', 'rn'], 'n' => ['m', 'r', 'ñ'], 'o' => ['0', 'ó', 'ọ'], 'q' => ['g'], 's' => ['ş', 'ș'], 't' => ['ţ'], 'u' => ['v', 'ú'], 'v' => ['u'], 'w' => ['vv'], 'y' => ['ý'], 'z' => ['ż'], 'a' => ['á', 'ạ', 'ą'], 'rn' => ['m'], 'cl' => ['d']];
    private const CYRILLIC = ['a' => 'а', 'b' => 'ь', 'c' => 'с', 'd' => 'ԁ', 'e' => 'е', 'g' => 'ԍ', 'h' => 'һ', 'i' => 'і', 'j' => 'ј', 'k' => 'к', 'l' => 'ӏ', 'm' => 'м', 'o' => 'о', 'p' => 'р', 'q' => 'ԛ', 's' => 'ѕ', 't' => 'т', 'v' => 'ѵ', 'w' => 'ԝ', 'x' => 'х', 'y' => 'у'];
    private const KEYS = ['1' => '2q', '2' => '3wq1', '3' => '4ew2', '4' => '5re3', '5' => '6tr4', '6' => '7yt5', '7' => '8uy6', '8' => '9iu7', '9' => '0oi8', '0' => 'po9', 'q' => '12wa', 'w' => '3esaq2', 'e' => '4rdsw3', 'r' => '5tfde4', 't' => '6ygfr5', 'y' => '7uhgt6', 'u' => '8ijhy7', 'i' => '9okju8', 'o' => '0plki9', 'p' => 'lo0', 'a' => 'qwsz', 's' => 'edxzaw', 'd' => 'rfcxse', 'f' => 'tgvcdr', 'g' => 'yhbvft', 'h' => 'ujnbgy', 'j' => 'ikmnhu', 'k' => 'olmji', 'l' => 'kop', 'z' => 'asx', 'x' => 'zsdc', 'c' => 'xdfv', 'v' => 'cfgb', 'b' => 'vghn', 'n' => 'bhjm', 'm' => 'njk'];
    private const TLDS = ['com', 'net', 'org', 'co.mz', 'mz', 'info', 'biz', 'online', 'site', 'shop', 'store', 'app', 'co', 'io', 'xyz', 'top', 'live', 'pt', 'com.br', 'africa', 'co.za', 'click', 'support', 'help'];
    private const WORDS = ['login', 'online', 'app', 'suporte', 'support', 'secure', 'seguro', 'conta', 'pay', 'pagamento', 'verify', 'moz', 'mz', 'oficial', 'promo'];

    public function slug(): string { return 'domain.lookalikes'; }
    public function module(): string { return 'domain'; }
    public function source(): string { return 'dnstwist: domínios parecidos'; }

    /** @return array<string,string> domínio => técnica */
    public static function variants(string $domain): array
    {
        [$n, $tld] = explode('.', $domain, 2);
        $len = strlen($n);
        $by = [];
        $cut = static fn (int $a, int $b) => substr($n, $a, $b);
        foreach (self::TLDS as $t) {
            $by['outra terminação'][] = [$n, $t];
        }
        for ($i = 0; $i < $len; $i++) {
            $a = $cut(0, $i);
            $b = substr($n, $i + 1);
            $ch = $n[$i];
            foreach (self::GLYPHS[$ch] ?? [] as $g) {
                $by['letra parecida'][] = [$a . $g . $b, $tld];
            }
            foreach (self::GLYPHS[$cut($i, 2)] ?? [] as $g) {
                $by['letra parecida'][] = [$a . $g . substr($n, $i + 2), $tld];
            }
            $by['letra em falta'][] = [$a . $b, $tld];
            $by['letra repetida'][] = [$a . $ch . $ch . $b, $tld];
            if ($i < $len - 1) {
                $by['letras trocadas'][] = [$a . $n[$i + 1] . $ch . substr($n, $i + 2), $tld];
            }
            if ($i > 0) {
                $by['hífen acrescentado'][] = [$a . '-' . $ch . $b, $tld];
            }
            if (strpbrk($ch, 'aeiou')) {
                foreach (str_split('aeiou') as $v) {
                    $by['vogal trocada'][] = [$a . $v . $b, $tld];
                }
            }
            foreach (str_split(self::KEYS[$ch] ?? '') as $k) {
                if ($k !== '') {
                    $by['tecla vizinha'][] = [$a . $k . $b, $tld];
                }
            }
            for ($bit = 1; $bit < 128; $bit <<= 1) {
                $x = chr(ord($ch) ^ $bit);
                if (preg_match('/[a-z0-9-]/', $x)) {
                    $by['erro de um bit'][] = [$a . $x . $b, $tld];
                }
            }
        }
        $by['palavra acrescentada'] = [];
        foreach (self::WORDS as $w) {
            array_push($by['palavra acrescentada'], [$n . '-' . $w, $tld], [$n . $w, $tld], [$w . '-' . $n, $tld]);
        }
        foreach (range('a', 'z') as $l) {
            $by['letra acrescentada'][] = [$n . $l, $tld];
        }
        $cyr = strtr($n, self::CYRILLIC);
        if (!preg_match('/[a-z0-9]/', $cyr)) {
            $by['alfabeto cirílico'][] = [$cyr, $tld];
        }
        // Reparte o limite por todas as técnicas, em vez de esgotar nas primeiras.
        $out = [];
        for ($i = 0; $by && count($out) < self::LIMIT; $i++) {
            foreach ($by as $tech => $list) {
                if (!isset($list[$i])) {
                    unset($by[$tech]);
                    continue;
                }
                $full = implode('.', $list[$i]);
                $full = preg_match('/[^\x20-\x7e]/', $full) ? (string) idn_to_ascii($full, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) : $full;
                if ($full !== $domain && preg_match('/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.[a-z.]+$/', $full)) {
                    $out[$full] ??= $tech;
                }
            }
        }
        return $out;
    }

    public function collect(CollectContext $c): void
    {
        $d = IndicatorParser::registrable($c->value);
        $all = self::variants($d);
        $a = $c->dns->bulk([$d, ...array_keys($all)]);
        $own = $a[$d] ?? [];
        unset($a[$d]);
        $silent = count(array_filter($a, static fn ($v) => $v === null));
        if ($silent > count($a) / 2) {
            throw new SourceException(SourceException::UNAVAILABLE, 'O serviço de DNS não respondeu à maioria das variantes.', true);
        }
        $reg = array_filter($a);
        if (!$reg) {
            $c->none(count($all) . ' variantes verificadas: nenhuma está em uso.');
            return;
        }
        $mx = $c->dns->bulk(array_keys($reg), 'MX');
        $rows = [];
        $mail = $same = 0;
        foreach ($reg as $n => $ip) {
            $isOwn = (bool) array_intersect($ip, $own);
            $m = (bool) ($mx[$n] ?? []);
            $same += (int) $isOwn;
            $mail += (int) ($m && !$isOwn);
            $shown = str_contains($n, 'xn--') ? (idn_to_utf8($n, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $n) . " ($n)" : $n;
            $rows[$n] = "$shown: {$all[$n]}, {$ip[0]}" . ($m ? ', recebe correio' : '') . ($isOwn ? ', mesmo servidor do original' : '');
        }
        uksort($rows, static fn ($x, $y) => [($mx[$y] ?? []) !== [], $x] <=> [($mx[$x] ?? []) !== [], $y]);
        $n = count($reg);
        $c->finding(['title' => $n === 1 ? '1 domínio parecido está em uso' : "$n domínios parecidos estão em uso", 'category' => 'semelhantes', 'assertion' => 'indication', 'severity' => $mail ? 'low' : 'none', 'url' => 'https://github.com/elceef/dnstwist',
            'description' => 'Foram testadas ' . count($all) . " variantes que alguém poderia confundir com $d. " . ($mail ? "$mail podem receber e enviar email, o que facilita imitar a organização. " : '') . 'Estar registado não prova má-fé: nomes curtos e palavras comuns têm donos legítimos.' . "\n• " . implode("\n• ", array_slice($rows, 0, 50)),
            'data' => ['testadas' => count($all), 'em_uso' => $n, 'com_correio' => $mail, 'do_mesmo_servidor' => $same, 'dominios' => $rows]]);
    }
}
