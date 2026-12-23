<?php
declare(strict_types=1);

namespace App\Middleware;

use App\Core\{Auth as AuthService, Response};

final class Guest
{
    public function handle(?string $arg): void
    {
        if (AuthService::user()) {
            Response::redirect('');
        }
    }
}
