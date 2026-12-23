<?php
declare(strict_types=1);

namespace App\Middleware;

use App\Core\{Auth as AuthService, HttpException};

/** "role:admin" exige administrador; "role:write" exige permissão de escrita. */
final class Role
{
    public function handle(?string $arg): void
    {
        (new Auth())->handle(null);
        $ok = $arg === 'admin' ? AuthService::isAdmin() : AuthService::canWrite();
        if (!$ok) {
            throw new HttpException(403, 'O seu perfil não tem permissão para esta operação.');
        }
    }
}
