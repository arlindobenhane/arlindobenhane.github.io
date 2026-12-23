<?php
declare(strict_types=1);

use App\Core\{HttpException, Logger, Request, Response, Router, Session, View};

require dirname(__DIR__) . '/app/bootstrap.php';

if (!is_file(storage_path('installed.lock'))) {
    header('Location: ' . url('install.php'));
    exit;
}

Response::securityHeaders();

try {
    Session::start();
    $router = new Router(require base_path('routes/web.php'));
    echo $router->dispatch(Request::method(), Request::path());
} catch (HttpException $e) {
    if (Request::wantsJson()) {
        Response::json(['error' => $e->getMessage()], $e->status);
    }
    http_response_code($e->status);
    echo View::page('error', ['title' => 'Erro ' . $e->status, 'status' => $e->status, 'message' => $e->getMessage()], 'plain');
} catch (Throwable $e) {
    $id = Logger::exception($e);
    $message = "Ocorreu um erro interno. Referência para o registo: $id.";
    if (Request::wantsJson()) {
        Response::json(['error' => $message], 500);
    }
    http_response_code(500);
    echo View::page('error', ['title' => 'Erro interno', 'status' => 500, 'message' => $message], 'plain');
}
