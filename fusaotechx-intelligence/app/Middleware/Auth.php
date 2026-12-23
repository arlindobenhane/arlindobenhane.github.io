<?php
declare(strict_types=1);

namespace App\Middleware;

use App\Core\{Auth as AuthService, HttpException, Request, Response};

final class Auth
{
    public function handle(?string $arg): void
    {
        if (AuthService::user()) {
            return;
        }
        if (Request::wantsJson()) {
            throw new HttpException(401, 'Sessão terminada. Inicie sessão novamente.');
        }
        Response::redirect('login');
    }
}
