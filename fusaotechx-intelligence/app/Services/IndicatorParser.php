<?php
declare(strict_types=1);

namespace App\Services;

use InvalidArgumentException;
use libphonenumber\{NumberParseException, PhoneNumberFormat, PhoneNumberUtil};

/** Reconhece, valida e normaliza indicadores. Sem acesso à rede. */
final class IndicatorParser
{
    public static function detect(string $value): string
    {
        $v = trim(self::refang($value));
        if (mb_strlen($v) > 250 || substr_count($v, "\n") > 1) {
            return 'text';
        }
        if (preg_match('#^https?://#i', $v)) {
            return 'url';
        }
        if (filter_var($v, FILTER_VALIDATE_IP)) {
            return 'ip';
        }
        if (preg_match('/^([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i', $v)) {
            return 'hash';
        }
        if (preg_match('/^[^\s@]+@[^\s@]+\.[^\s@]+$/u', $v)) {
            return 'email';
        }
        if (preg_match('/^\+?[\d\s().-]{7,20}$/', $v) && preg_match_all('/\d/', $v) >= 7) {
            return 'phone';
        }
        if (preg_match('/^(?:[\p{L}\d-]+\.)+\p{L}{2,}$/u', $v)) {
            return 'domain';
        }
        if (preg_match('#^(?:[\p{L}\d-]+\.)+\p{L}{2,}/#u', $v)) {
            return 'url';
        }
        if (preg_match('/^@?[A-Za-z0-9._-]{2,40}$/', $v) && ($v[0] === '@' || preg_match('/[\d_.-]/', $v))) {
            return 'username';
        }
        // Uma só palavra em minúsculas é quase sempre um username; nomes próprios escrevem-se com maiúscula.
        if (preg_match('/^[a-z]{3,40}$/', $v)) {
            return 'username';
        }
        if (self::looksLikeOrganization($v)) {
            return 'organization';
        }
        return 'name';
    }

    public static function looksLikeOrganization(string $v): bool
    {
        return (bool) preg_match('/\b(lda|limitada|s\.?a\.?|sarl|e\.?i\.?|ltd|llc|inc|gmbh|plc|banco|minist[ée]rio|universidade|instituto|associa[çc][ãa]o|funda[çc][ãa]o|empresa|grupo|companhia|cooperativa)\.?(\s|$)/iu', $v);
    }

    /** Converte notação "desarmada" (hxxp, [.]) para a forma normal. */
    public static function refang(string $v): string
    {
        $v = preg_replace('/\bhxxp(s?):/i', 'http$1:', $v);
        return str_replace(['[.]', '(.)', '[dot]', '[:]', '[at]', '[@]'], ['.', '.', '.', ':', '@', '@'], $v);
    }

    /**
     * @return array{type:string,value:string}
     * @throws InvalidArgumentException com mensagem para o utilizador
     */
    public static function normalize(string $type, string $value): array
    {
        $v = trim($value);
        if ($v === '') {
            throw new InvalidArgumentException('Valor vazio.');
        }
        if ($type === 'auto' || $type === '') {
            $type = self::detect($v);
        }
        if ($type !== 'text') {
            $v = trim((string) preg_replace('/\s+/u', ' ', self::refang($v)));
        }
        $v = match ($type) {
            'name', 'organization' => self::text($v, 2, 150),
            'text' => self::text($v, 3, 200000),
            'email' => self::email($v),
            'phone' => self::phone($v),
            'username' => self::username($v),
            'url' => self::url($v),
            'domain' => self::domain($v),
            'ip' => filter_var($v, FILTER_VALIDATE_IP) ? inet_ntop(inet_pton($v)) : throw new InvalidArgumentException("\"$v\" não é um endereço IP válido."),
            'hash' => preg_match('/^([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i', $v) ? strtolower($v) : throw new InvalidArgumentException('O hash deve ser MD5, SHA-1 ou SHA-256.'),
            default => throw new InvalidArgumentException('Tipo de indicador desconhecido.'),
        };
        return ['type' => $type, 'value' => $v];
    }

    private static function text(string $v, int $min, int $max): string
    {
        $len = mb_strlen($v);
        if ($len < $min || $len > $max) {
            throw new InvalidArgumentException("O texto deve ter entre $min e $max caracteres.");
        }
        return $v;
    }

    private static function email(string $v): string
    {
        $at = strrpos($v, '@');
        if ($at === false) {
            throw new InvalidArgumentException("\"$v\" não é um endereço de email válido.");
        }
        $addr = substr($v, 0, $at) . '@' . self::domain(substr($v, $at + 1));
        if (!filter_var($addr, FILTER_VALIDATE_EMAIL, FILTER_FLAG_EMAIL_UNICODE)) {
            throw new InvalidArgumentException("\"$v\" não é um endereço de email válido.");
        }
        return mb_strtolower($addr);
    }

    private static function phone(string $v): string
    {
        $util = PhoneNumberUtil::getInstance();
        try {
            $n = $util->parse($v, Settings::get('default_region') ?: 'MZ');
        } catch (NumberParseException) {
            throw new InvalidArgumentException("\"$v\" não é um número de telefone reconhecível. Use o formato internacional, por exemplo +258 84 000 0000.");
        }
        if (!$util->isPossibleNumber($n)) {
            throw new InvalidArgumentException("\"$v\" não tem um comprimento possível para o país indicado.");
        }
        return $util->format($n, PhoneNumberFormat::E164);
    }

    private static function username(string $v): string
    {
        $v = ltrim($v, '@');
        if (!preg_match('/^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,38}[A-Za-z0-9_-])?$/', $v)) {
            throw new InvalidArgumentException('O nome de utilizador só pode ter letras, números, ponto, hífen e sublinhado (até 40 caracteres).');
        }
        return $v;
    }

    private static function url(string $v): string
    {
        if (!preg_match('#^[a-z][a-z0-9+.-]*://#i', $v)) {
            $v = 'https://' . $v;
        }
        $p = parse_url($v);
        if (!$p || !in_array(strtolower($p['scheme'] ?? ''), ['http', 'https'], true) || empty($p['host'])) {
            throw new InvalidArgumentException("\"$v\" não é um URL http(s) válido.");
        }
        $host = filter_var(trim($p['host'], '[]'), FILTER_VALIDATE_IP) ? $p['host'] : self::domain($p['host']);
        return strtolower($p['scheme']) . '://' . $host . (isset($p['port']) ? ':' . $p['port'] : '')
            . str_replace(' ', '%20', $p['path'] ?? '/') . (isset($p['query']) ? '?' . $p['query'] : '');
    }

    public static function domain(string $v): string
    {
        $d = mb_strtolower(rtrim(trim($v), '.'));
        if (preg_match('/[^\x20-\x7e]/', $d) && function_exists('idn_to_ascii')) {
            $d = idn_to_ascii($d, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: '';
        }
        if (strlen($d) > 253 || !preg_match('/^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/', $d)) {
            throw new InvalidArgumentException("\"$v\" não é um domínio válido.");
        }
        return $d;
    }

    /** Domínio registável. Aproximação para os sufixos compostos mais comuns, incluindo .mz. */
    public static function registrable(string $domain): string
    {
        $p = explode('.', $domain);
        $n = count($p);
        if ($n <= 2) {
            return $domain;
        }
        $compound = strlen($p[$n - 1]) === 2 && in_array($p[$n - 2], ['co', 'com', 'org', 'net', 'gov', 'edu', 'ac', 'adv', 'mil', 'go', 'or', 'ne', 'gob', 'info', 'web', 'nom'], true);
        return implode('.', array_slice($p, $compound ? -3 : -2));
    }

    public static function hash(string $type, string $value): string
    {
        $v = in_array($type, ['url', 'text', 'image', 'document'], true) ? $value : mb_strtolower($value);
        return hash('sha256', $type . '|' . $v);
    }
}
