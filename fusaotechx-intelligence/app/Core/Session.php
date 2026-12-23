<?php
declare(strict_types=1);

namespace App\Core;

final class Session
{
    public static function start(): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            return;
        }
        $dir = storage_path('sessions');
        if (is_writable($dir)) {
            session_save_path($dir);
        }
        ini_set('session.use_strict_mode', '1');
        ini_set('session.gc_maxlifetime', (string) config('app.session_idle'));
        ini_set('session.gc_probability', '1');
        session_name('ftxi_session');
        session_set_cookie_params([
            'lifetime' => 0, 'path' => base_url() . '/', 'secure' => Request::isSecure(),
            'httponly' => true, 'samesite' => 'Lax',
        ]);
        session_start();
        $now = time();
        if (isset($_SESSION['_seen']) && $now - $_SESSION['_seen'] > config('app.session_idle')) {
            $_SESSION = [];
            session_regenerate_id(true);
        }
        $_SESSION['_seen'] = $now;
    }

    public static function flash(string $type, string $message): void
    {
        $_SESSION['_flash'][] = [$type, $message];
    }

    public static function takeFlash(): array
    {
        $f = $_SESSION['_flash'] ?? [];
        unset($_SESSION['_flash']);
        return $f;
    }
}
