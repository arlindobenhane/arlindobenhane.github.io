<?php
declare(strict_types=1);

namespace App\Core;

final class Response
{
    public static function redirect(string $path): never
    {
        header('Location: ' . url($path), true, 303);
        exit;
    }

    public static function json(mixed $data, int $status = 200): never
    {
        http_response_code($status);
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        echo to_json($data);
        exit;
    }

    public static function file(string $path, string $mime, string $name, bool $inline = false): never
    {
        if (!is_file($path)) {
            throw new HttpException(404, 'Ficheiro não encontrado.');
        }
        while (ob_get_level()) {
            ob_end_clean();
        }
        $ascii = preg_replace('/[^A-Za-z0-9._-]+/', '_', $name);
        header('Content-Type: ' . $mime);
        header('Content-Length: ' . filesize($path));
        header('Content-Disposition: ' . ($inline ? 'inline' : 'attachment') . "; filename=\"$ascii\"; filename*=UTF-8''" . rawurlencode($name));
        header('Cache-Control: private, max-age=300');
        readfile($path);
        exit;
    }

    public static function securityHeaders(): void
    {
        header("Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self' blob:; "
            . "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self' data: blob:; "
            . "form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: DENY');
        header('Referrer-Policy: no-referrer');
        header('Permissions-Policy: camera=(), microphone=(), geolocation=()');
        header('X-Robots-Tag: noindex, nofollow');
        if (Request::isSecure()) {
            header('Strict-Transport-Security: max-age=31536000');
        }
    }
}
