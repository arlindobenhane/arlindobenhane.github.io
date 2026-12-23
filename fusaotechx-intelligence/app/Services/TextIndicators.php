<?php
declare(strict_types=1);

namespace App\Services;

use InvalidArgumentException;
use libphonenumber\{PhoneNumberFormat, PhoneNumberUtil};

/** Extrai indicadores, datas e entidades de texto livre através de padrões. */
final class TextIndicators
{
    private const FILE_EXT = ['pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'csv', 'jpg', 'jpeg', 'png', 'gif', 'webp', 'svg', 'zip', 'rar', 'exe', 'dll', 'php', 'html', 'htm', 'js', 'css', 'json', 'xml', 'md', 'py', 'sh', 'bat', 'log', 'sql', 'mp3', 'mp4'];

    /** @return array<string,string[]> chaves: url, email, ip, domain, phone, hash, date, organization */
    public static function extract(string $text, int $limit = 50): array
    {
        $t = IndicatorParser::refang(mb_substr($text, 0, 500000));
        $out = array_fill_keys(['url', 'email', 'ip', 'domain', 'phone', 'hash', 'date', 'organization'], []);

        preg_match_all('#https?://[^\s<>"\'\)\]\}]+#iu', $t, $m);
        foreach ($m[0] as $u) {
            self::add($out, 'url', rtrim($u, '.,;:!?'));
        }
        $rest = preg_replace('#https?://[^\s<>"\'\)\]\}]+#iu', ' ', $t);
        preg_match_all('/[A-Z0-9._%+-]+@(?:[A-Z0-9-]+\.)+[A-Z]{2,24}\b/i', $rest, $m);
        foreach ($m[0] as $x) {
            self::add($out, 'email', $x);
        }
        $rest = preg_replace('/[A-Z0-9._%+-]+@(?:[A-Z0-9-]+\.)+[A-Z]{2,24}\b/i', ' ', $rest);
        preg_match_all('/(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.]*\d)/', $rest, $m);
        foreach ($m[0] as $x) {
            self::add($out, 'ip', $x);
        }
        preg_match_all('/\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b/i', $rest, $m);
        foreach ($m[0] as $x) {
            self::add($out, 'hash', $x);
        }
        preg_match_all('/(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,18}(?![\w-])/i', $rest, $m);
        foreach ($m[0] as $x) {
            $tld = strtolower(substr(strrchr($x, '.'), 1));
            // Exige minúsculas no TLD: evita juntar o fim de uma frase ao início da seguinte.
            if (!in_array($tld, self::FILE_EXT, true) && ctype_lower(substr(strrchr($x, '.'), 1)) && !preg_match('/^(?:[a-z]\.)+[a-z]+$/i', $x)) {
                self::add($out, 'domain', $x);
            }
        }
        $util = PhoneNumberUtil::getInstance();
        try {
            foreach ($util->findNumbers(mb_substr($rest, 0, 60000), Settings::get('default_region') ?: 'MZ') as $match) {
                $out['phone'][$util->format($match->number(), PhoneNumberFormat::E164)] = true;
            }
        } catch (\Throwable) {
            // texto que a biblioteca não consegue percorrer: seguem os restantes tipos
        }
        $months = 'janeiro|fevereiro|março|abril|maio|junho|julho|agosto|setembro|outubro|novembro|dezembro';
        preg_match_all("/\b(?:\d{4}-\d{2}-\d{2}|\d{1,2}[\/.-]\d{1,2}[\/.-](?:19|20)\d{2}|\d{1,2}º?\s+de\s+(?:$months)\s+de\s+\d{4})\b/iu", $rest, $m);
        foreach ($m[0] as $x) {
            $out['date'][$x] = true;
        }
        preg_match_all('/(?:\p{Lu}[\p{L}&.-]*\s+){1,5}(?:Lda|Limitada|S\.A\.?|SA|SARL|Ltd|LLC|Inc|GmbH)\b\.?/u', $rest, $m);
        foreach ($m[0] as $x) {
            $out['organization'][trim((string) preg_replace('/\s+/u', ' ', $x))] = true;
        }
        return array_map(static fn ($v) => array_slice(array_map('strval', array_keys($v)), 0, $limit), $out);
    }

    private static function add(array &$out, string $type, string $value): void
    {
        try {
            $out[$type][IndicatorParser::normalize($type, $value)['value']] = true;
        } catch (InvalidArgumentException) {
            // parecia um indicador mas não é válido
        }
    }
}
