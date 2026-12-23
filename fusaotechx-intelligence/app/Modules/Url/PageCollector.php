<?php
declare(strict_types=1);

namespace App\Modules\Url;

use App\Engines\{CollectContext, Collector, Rules};
use App\Services\{HttpResult, IndicatorParser, SourceClient, SourceException, TextIndicators};
use DOMDocument;
use DOMXPath;

/** Página inicial de um domínio (domain.http) ou URL concreto (url.page). Um único pedido, como um visitante. */
final class PageCollector extends Collector
{
    private const SOCIAL = ['facebook.com' => 'Facebook', 'instagram.com' => 'Instagram', 'x.com' => 'X', 'twitter.com' => 'X', 'linkedin.com' => 'LinkedIn', 'youtube.com' => 'YouTube', 'tiktok.com' => 'TikTok', 'github.com' => 'GitHub', 'pinterest.com' => 'Pinterest', 't.me' => 'Telegram', 'wa.me' => 'WhatsApp', 'whatsapp.com' => 'WhatsApp', 'medium.com' => 'Medium', 'reddit.com' => 'Reddit'];
    private const TECH = [
        'WordPress' => '#/wp-(?:content|includes)/|name="generator" content="WordPress#i', 'Joomla' => '#/media/(?:jui|system)/|content="Joomla#i', 'Drupal' => '#/sites/default/files|Drupal\.settings|content="Drupal#i',
        'Shopify' => '#cdn\.shopify\.com#i', 'Wix' => '#static\.wixstatic\.com#i', 'Squarespace' => '#squarespace\.com#i', 'Webflow' => '#data-wf-page|webflow\.js#i', 'Hostinger Website Builder' => '#zyrosite\.com#i',
        'WooCommerce' => '#/plugins/woocommerce/#i', 'Elementor' => '#/plugins/elementor/#i', 'Next.js' => '#/_next/static|__NEXT_DATA__#', 'Nuxt' => '#/_nuxt/|__NUXT__#', 'React' => '#data-reactroot|react(?:-dom)?(?:\.production)?\.min\.js#i', 'Vue.js' => '#data-v-[0-9a-f]{8}|vue(?:\.global)?(?:\.prod)?\.js#i', 'Angular' => '#ng-version=#',
        'Laravel' => '#name="csrf-token"|laravel#i', 'Bootstrap' => '#bootstrap(?:\.bundle)?(?:\.min)?\.(?:css|js)#i', 'Tailwind CSS' => '#cdn\.tailwindcss\.com|tailwind(?:\.min)?\.css#i', 'jQuery' => '#jquery(?:-[\d.]+)?(?:\.slim)?(?:\.min)?\.js#i',
        'Google Analytics' => '#googletagmanager\.com/gtag|google-analytics\.com#i', 'Google Tag Manager' => '#googletagmanager\.com/gtm#i', 'Meta Pixel' => '#connect\.facebook\.net/[^"\']+/fbevents#i', 'reCAPTCHA' => '#google\.com/recaptcha#i', 'Cloudflare Turnstile' => '#challenges\.cloudflare\.com#i', 'Moodle' => '#/theme/yui_combo\.php|content="moodle#i',
    ];

    public function __construct(private bool $isDomain)
    {
    }

    public function slug(): string { return $this->isDomain ? 'domain.http' : 'url.page'; }
    public function module(): string { return $this->isDomain ? 'domain' : 'url'; }
    public function source(): string { return 'Website público'; }

    public function collect(CollectContext $c): void
    {
        $o = ['accept' => [400, 401, 403, 404, 405, 410, 429, 451, 500, 502, 503], 'ttl' => 3600, 'max' => 2_000_000, 'headers' => ['Accept' => 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.5', 'Accept-Language' => 'pt,en;q=0.7']];
        $plainOnly = false;
        if ($this->isDomain) {
            try {
                $r = $c->http->get("https://{$c->value}/", $o);
            } catch (SourceException $e) {
                $r = $c->http->get("http://{$c->value}/", $o);
                $plainOnly = !str_starts_with($r->url, 'https:');
            }
        } else {
            $r = $c->http->get($c->value, $o);
        }
        $this->analyse($c, $r, $plainOnly);
    }

    private function analyse(CollectContext $c, HttpResult $r, bool $plainOnly): void
    {
        $self = $c->self();
        $host = strtolower((string) parse_url($r->url, PHP_URL_HOST));
        $isHtml = stripos($r->headers['content-type'] ?? 'text/html', 'html') !== false;
        $html = $isHtml ? self::toUtf8($r) : '';
        $x = null;
        if ($html !== '') {
            $dom = new DOMDocument();
            @$dom->loadHTML('<?xml encoding="UTF-8">' . $html, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
            $x = new DOMXPath($dom);
        }
        $one = static fn (string $q) => $x ? trim((string) $x->evaluate("string($q)")) : '';
        $meta = static fn (string $n) => $one("//meta[translate(@name,'ABCDEFGHIJKLMNOPQRSTUVWXYZ','abcdefghijklmnopqrstuvwxyz')='$n' or @property='$n']/@content");
        $title = excerpt($one('//title'), 200);
        $image = $meta('og:image');

        $c->finding(['title' => $title ?: ($this->isDomain ? "Website de {$c->value}" : 'Página sem título'), 'category' => 'website', 'assertion' => 'fact', 'url' => $r->url,
            'image' => $image ? SourceClient::absolute($r->url, $image) : null,
            'description' => excerpt($meta('description') ?: $meta('og:description'), 500) ?: "Resposta HTTP {$r->status}, sem descrição.",
            'data' => ['http' => $r->status, 'endereco_final' => $r->url, 'servidor' => $r->headers['server'] ?? null, 'tipo' => $r->headers['content-type'] ?? null, 'idioma' => $one('/html/@lang'),
                'autor' => $meta('author'), 'publicado' => $meta('article:published_time'), 'site' => $meta('og:site_name'), 'hashtags' => self::hashtags($meta('description') . ' ' . $meta('og:description')), 'redirecionamentos' => array_map(static fn ($h) => "{$h['status']} → {$h['to']}", $r->redirects)]]);

        if (!$this->isDomain && $host) {
            $orig = strtolower((string) parse_url($c->value, PHP_URL_HOST));
            if (!filter_var($orig, FILTER_VALIDATE_IP)) {
                $c->relate($self, $c->entity('domain', $orig), 'alojado em', "O URL pertence ao domínio $orig.");
                $c->discover('domain', $orig, 'Domínio do URL investigado');
            }
        }
        $origin = $this->isDomain ? $c->value : (string) parse_url($c->value, PHP_URL_HOST);
        if ($host && IndicatorParser::registrable($host) !== IndicatorParser::registrable($origin) && !filter_var($host, FILTER_VALIDATE_IP)) {
            $c->finding(['title' => "Redireciona para outro domínio: $host", 'category' => 'alerta', 'assertion' => 'fact', 'severity' => 'low', 'url' => $r->url,
                'description' => implode("\n", array_map(static fn ($h) => "{$h['from']} → {$h['to']}", $r->redirects))]);
            $c->relate($self, $c->entity('domain', $host), 'redireciona para', "O pedido a $origin terminou em {$r->url}.", $r->url);
        }
        $this->headers($c, $r, $plainOnly);
        if ($html !== '') {
            $this->technologies($c, $r, $html);
            $this->contacts($c, $r, $x, $self);
            $this->phishing($c, $r, $x, $host);
        }
    }

    private function headers(CollectContext $c, HttpResult $r, bool $plainOnly): void
    {
        $issues = [];
        if ($plainOnly) {
            $issues[] = 'O site não responde por HTTPS: os dados circulam sem cifra';
        }
        foreach (['strict-transport-security' => 'Sem HSTS', 'content-security-policy' => 'Sem Content-Security-Policy', 'x-content-type-options' => 'Sem X-Content-Type-Options'] as $h => $label) {
            if (!isset($r->headers[$h])) {
                $issues[] = $label;
            }
        }
        if (!isset($r->headers['x-frame-options']) && !str_contains($r->headers['content-security-policy'] ?? '', 'frame-ancestors')) {
            $issues[] = 'Pode ser incorporado noutros sites (clickjacking)';
        }
        if (preg_match('#\d+\.\d+#', ($r->headers['server'] ?? '') . ' ' . ($r->headers['x-powered-by'] ?? ''))) {
            $issues[] = 'Revela versões de software: ' . trim(($r->headers['server'] ?? '') . ' ' . ($r->headers['x-powered-by'] ?? ''));
        }
        foreach (explode("\n", $r->headers['set-cookie'] ?? '') as $ck) {
            if ($ck !== '' && preg_match('/sess|auth|token/i', strtok($ck, '=')) && (stripos($ck, 'httponly') === false || stripos($ck, 'secure') === false)) {
                $issues[] = 'Cookie de sessão "' . strtok($ck, '=') . '" sem HttpOnly ou Secure';
            }
        }
        if ($issues) {
            $c->finding(['title' => count($issues) . ' pontos de configuração a rever', 'category' => 'configuracao', 'assertion' => 'fact', 'severity' => $plainOnly ? 'medium' : 'none', 'url' => $r->url,
                'description' => implode("\n", $issues), 'data' => ['pontos' => $issues]]);
        }
    }

    private function technologies(CollectContext $c, HttpResult $r, string $html): void
    {
        $tech = [];
        foreach (self::TECH as $name => $re) {
            if (preg_match($re, $html)) {
                $tech[] = $name;
            }
        }
        $h = strtolower(to_json($r->headers));
        foreach (['cloudflare' => 'Cloudflare', 'litespeed' => 'LiteSpeed', 'nginx' => 'nginx', 'apache' => 'Apache', 'microsoft-iis' => 'Microsoft IIS', 'php' => 'PHP', 'asp.net' => 'ASP.NET', 'express' => 'Express', 'hcdn' => 'Hostinger CDN', 'vercel' => 'Vercel', 'netlify' => 'Netlify', 'x-amz-cf' => 'Amazon CloudFront'] as $n => $name) {
            if (str_contains($h, $n)) {
                $tech[] = $name;
            }
        }
        if (preg_match('/<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)/i', $html, $m)) {
            $tech[] = 'Gerador: ' . $m[1];
        }
        if ($tech) {
            $c->finding(['title' => 'Tecnologias detetadas', 'category' => 'tecnologia', 'assertion' => 'indication', 'url' => $r->url,
                'description' => implode(', ', array_unique($tech)) . '. Deteção por assinaturas no HTML e nos cabeçalhos.', 'data' => ['tecnologias' => array_values(array_unique($tech))]]);
        }
        if (preg_match_all('/\b(UA-\d{5,10}-\d{1,3}|G-[A-Z0-9]{8,12}|GTM-[A-Z0-9]{5,8}|ca-pub-\d{10,18})\b/', $html, $m)) {
            $ids = array_values(array_unique($m[1]));
            $c->finding(['title' => 'Identificadores de medição e publicidade', 'category' => 'tecnologia', 'assertion' => 'fact', 'url' => $r->url,
                'description' => implode(', ', $ids) . '. O mesmo identificador noutro site sugere gestão comum.', 'data' => ['ids' => $ids]]);
        }
    }

    private function contacts(CollectContext $c, HttpResult $r, DOMXPath $x, int $self): void
    {
        $links = [];
        foreach ($x->query('//a/@href') ?: [] as $a) {
            $links[] = trim($a->nodeValue);
        }
        $social = [];
        $emails = [];
        $phones = [];
        foreach (array_unique($links) as $l) {
            if (preg_match('/^mailto:([^?]+)/i', $l, $m)) {
                $emails[] = rawurldecode($m[1]);
            } elseif (preg_match('/^tel:(.+)/i', $l, $m)) {
                $phones[] = rawurldecode($m[1]);
            } elseif (preg_match('#^https?://#i', $l)) {
                $d = IndicatorParser::registrable(preg_replace('/^www\./', '', strtolower((string) parse_url($l, PHP_URL_HOST))));
                $path = trim((string) parse_url($l, PHP_URL_PATH), '/');
                if (isset(self::SOCIAL[$d]) && $path !== '' && !preg_match('#^(sharer|share|intent|dialog|home|policies|legal|hashtag)#i', $path)) {
                    $social[$l] = self::SOCIAL[$d];
                }
            }
        }
        foreach ($x->query('//script|//style|//noscript') as $n) {
            $n->parentNode->removeChild($n);
        }
        $text = TextIndicators::extract((string) $x->evaluate('string(//body)'), 15);
        $emails = array_merge($emails, $text['email']);
        $norm = static function (string $type, array $list): array {
            $out = [];
            foreach ($list as $v) {
                try {
                    $out[IndicatorParser::normalize($type, $v)['value']] = true;
                } catch (\InvalidArgumentException) {
                }
            }
            return array_slice(array_map('strval', array_keys($out)), 0, 10);
        };
        $emails = $norm('email', $emails);
        $phones = $norm('phone', array_merge($phones, preg_grep('/^\+258/', $text['phone']) ?: []));
        $social = array_slice($social, 0, 12, true);
        if (!$emails && !$phones && !$social) {
            return;
        }
        $lines = [];
        if ($emails) { $lines[] = 'Emails: ' . implode(', ', $emails); }
        if ($phones) { $lines[] = 'Telefones: ' . implode(', ', $phones); }
        foreach ($social as $l => $n) { $lines[] = "$n: $l"; }
        $c->finding(['title' => 'Contactos e perfis publicados na página', 'category' => 'contactos', 'assertion' => 'fact', 'url' => $r->url,
            'description' => implode("\n", $lines), 'data' => ['emails' => $emails, 'telefones' => $phones, 'redes' => array_keys($social)]]);
        foreach (['email' => $emails, 'phone' => $phones] as $type => $list) {
            foreach ($list as $v) {
                $c->relate($self, $c->entity($type, $v), 'publica contacto', "$v está publicado em {$r->url}.", $r->url);
            }
        }
        foreach ($social as $l => $n) {
            $c->relate($self, $c->entity('profile', $l, ['plataforma' => $n]), 'liga a perfil', "A página contém uma ligação para este perfil de $n.", $r->url);
        }
    }

    /** Sinais clássicos de phishing, por regras explícitas. */
    private function phishing(CollectContext $c, HttpResult $r, DOMXPath $x, string $host): void
    {
        $signs = [];
        $pw = $x->query('//input[@type="password"]')->length > 0;
        if ($pw) {
            foreach ($x->query('//form[.//input[@type="password"]]/@action') as $a) {
                $t = strtolower((string) parse_url(SourceClient::absolute($r->url, $a->nodeValue), PHP_URL_HOST));
                if ($t && IndicatorParser::registrable($t) !== IndicatorParser::registrable($host)) {
                    $signs[] = "formulário com palavra-passe envia dados para $t";
                }
            }
            if (str_starts_with($r->url, 'http:')) {
                $signs[] = 'pede palavra-passe sem HTTPS';
            }
            if (filter_var($host, FILTER_VALIDATE_IP)) {
                $signs[] = 'pede palavra-passe num endereço IP sem domínio';
            }
        }
        if (str_contains($host, 'xn--')) {
            $signs[] = 'usa caracteres internacionais no domínio, que podem imitar outro nome';
        }
        $brands = ['paypal', 'mpesa', 'emola', 'millenniumbim', 'standardbank', 'netflix', 'facebook', 'instagram', 'microsoft', 'dhl', 'whatsapp', 'binance'];
        foreach ($brands as $b) {
            $reg = IndicatorParser::registrable($host);
            if (str_contains(str_replace(['-', '.'], '', $host), $b) && strtok($reg, '.') !== $b && !Rules::isSharedPlatform($host)) {
                $signs[] = "o domínio contém o nome \"$b\" sem ser o domínio principal dessa marca";
            }
        }
        if ($signs) {
            $c->finding(['title' => 'Sinais compatíveis com phishing', 'category' => 'alerta', 'assertion' => 'indication', 'severity' => $pw ? 'high' : 'medium', 'url' => $r->url,
                'description' => ucfirst(implode('; ', $signs)) . '. São indícios por regras, não uma conclusão.', 'data' => ['sinais' => $signs]]);
        }
    }

    private static function hashtags(string $t): array
    {
        preg_match_all('/(?<![\w&])#[\p{L}\d_]{2,50}/u', html_entity_decode($t), $m);
        return array_values(array_unique($m[0]));
    }

    private static function toUtf8(HttpResult $r): string
    {
        $cs = preg_match('/charset=["\']?([\w-]+)/i', ($r->headers['content-type'] ?? '') . ' ' . substr($r->body, 0, 2048), $m) ? strtoupper($m[1]) : 'UTF-8';
        if ($cs !== 'UTF-8' && in_array($cs, array_map('strtoupper', mb_list_encodings()), true)) {
            return (string) mb_convert_encoding($r->body, 'UTF-8', $cs);
        }
        return utf8($r->body);
    }
}
