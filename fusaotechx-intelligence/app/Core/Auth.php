<?php
declare(strict_types=1);

namespace App\Core;

final class Auth
{
    private static ?array $user = null;

    public static function user(): ?array
    {
        if (self::$user !== null) {
            return self::$user;
        }
        $id = $_SESSION['uid'] ?? null;
        if (!$id) {
            return null;
        }
        $user = DB::one('SELECT id, name, email, role, is_active, session_version FROM users WHERE id = ?', [$id]);
        // session_version muda quando a palavra-passe muda ou a conta é bloqueada, o que termina as outras sessões.
        if (!$user || !$user['is_active'] || (int) $user['session_version'] !== ($_SESSION['uver'] ?? 0)) {
            unset($_SESSION['uid'], $_SESSION['uver']);
            return null;
        }
        return self::$user = $user;
    }

    public static function id(): ?int
    {
        return self::user() ? (int) self::user()['id'] : null;
    }

    public static function isAdmin(): bool
    {
        return (self::user()['role'] ?? '') === 'admin';
    }

    public static function canWrite(): bool
    {
        return in_array(self::user()['role'] ?? '', ['admin', 'investigator'], true);
    }

    public static function hash(string $password): string
    {
        return password_hash($password, defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT);
    }

    public static function attempt(string $email, string $password): bool
    {
        $user = DB::one('SELECT * FROM users WHERE email = ?', [mb_strtolower($email)]);
        // Verifica sempre um hash, para que o tempo de resposta não revele se a conta existe.
        static $dummy = null;
        $dummy ??= self::hash('x');
        $ok = password_verify($password, $user['password_hash'] ?? $dummy);
        if (!$user || !$ok || !$user['is_active']) {
            return false;
        }
        if (password_needs_rehash($user['password_hash'], defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT)) {
            DB::update('users', ['password_hash' => self::hash($password)], $user['id']);
        }
        self::login($user);
        return true;
    }

    public static function login(array $user): void
    {
        session_regenerate_id(true);
        unset($_SESSION['_csrf']);
        $_SESSION['uid'] = (int) $user['id'];
        $_SESSION['uver'] = (int) $user['session_version'];
        self::$user = null;
        DB::update('users', ['last_login_at' => date('Y-m-d H:i:s')], $user['id']);
    }

    public static function logout(): void
    {
        $_SESSION = [];
        session_regenerate_id(true);
        self::$user = null;
    }

    /** Regras de palavra-passe; devolve a mensagem de erro ou null. */
    public static function passwordError(string $password): ?string
    {
        if (mb_strlen($password) < 12) {
            return 'A palavra-passe deve ter pelo menos 12 caracteres.';
        }
        if (strlen(count_chars($password, 3)) < 6) {
            return 'A palavra-passe é demasiado repetitiva.';
        }
        return null;
    }
}
