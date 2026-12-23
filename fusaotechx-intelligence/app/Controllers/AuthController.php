<?php
declare(strict_types=1);

namespace App\Controllers;

use App\Core\{Auth, RateLimiter, Request, Response, Session, View};
use App\Services\Audit;

final class AuthController
{
    public function form(): string
    {
        return View::page('auth/login', ['title' => 'Iniciar sessão'], 'plain');
    }

    public function login(): string
    {
        $email = mb_strtolower(Request::str('email', '', 190));
        $ok = RateLimiter::hit('login-ip:' . Request::ip(), 20, 900);
        $ok = RateLimiter::hit('login-acc:' . $email, 6, 900) && $ok;
        if (!$ok) {
            Audit::log('login.blocked', $email);
            Session::flash('error', 'Demasiadas tentativas. Aguarde 15 minutos.');
            Response::redirect('login');
        }
        $password = is_string($_POST['password'] ?? null) ? substr($_POST['password'], 0, 1000) : '';
        // Os teclados de telemóvel acrescentam muitas vezes um espaço ao colar.
        if (!Auth::attempt($email, $password) && (trim($password) === $password || !Auth::attempt($email, trim($password)))) {
            Audit::log('login.failed', $email);
            Session::flash('error', 'Email ou palavra-passe incorretos.');
            Response::redirect('login');
        }
        RateLimiter::clear('login-acc:' . $email);
        Audit::log('login.success', $email);
        Response::redirect('');
    }

    public function logout(): string
    {
        Audit::log('logout');
        Auth::logout();
        Response::redirect('login');
    }
}
