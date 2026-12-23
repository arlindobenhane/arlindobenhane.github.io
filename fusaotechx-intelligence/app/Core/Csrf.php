<?php
declare(strict_types=1);

namespace App\Core;

final class Csrf
{
    public static function token(): string
    {
        return $_SESSION['_csrf'] ??= bin2hex(random_bytes(32));
    }

    public static function check(): void
    {
        // Um envio maior do que post_max_size chega sem campos nem ficheiros.
        if (!$_POST && !isset($_SERVER['HTTP_X_CSRF_TOKEN']) && (int) ($_SERVER['CONTENT_LENGTH'] ?? 0) > 0) {
            throw new HttpException(413, 'O envio excede o limite do servidor (' . ini_get('post_max_size') . '). Envie menos ficheiros ou aumente post_max_size no cPanel.');
        }
        $sent = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? $_POST['_token'] ?? '';
        if (!is_string($sent) || !hash_equals(self::token(), $sent)) {
            throw new HttpException(419, 'A sessão expirou. Recarregue a página e tente novamente.');
        }
    }
}
