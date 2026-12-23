<?php
declare(strict_types=1);

namespace App\Core;

final class Router
{
    /** @param array<int, array{0:string,1:string,2:array,3?:array}> $routes */
    public function __construct(private array $routes)
    {
    }

    public function dispatch(string $method, string $path): string
    {
        $allowed = false;
        foreach ($this->routes as $route) {
            [$verb, $pattern, $handler] = $route;
            $regex = '#^' . preg_replace(['#\{id\}#', '#\{(\w+)\}#'], ['(\d+)', '([\w.-]+)'], $pattern) . '$#';
            if (!preg_match($regex, $path, $m)) {
                continue;
            }
            if ($verb !== $method && !($verb === 'GET' && $method === 'HEAD')) {
                $allowed = true;
                continue;
            }
            foreach ($route[3] ?? ['auth'] as $middleware) {
                [$name, $arg] = array_pad(explode(':', $middleware, 2), 2, null);
                $class = 'App\\Middleware\\' . ucfirst($name);
                (new $class())->handle($arg);
            }
            if ($method === 'POST') {
                Csrf::check();
            }
            [$class, $action] = $handler;
            return (string) (new $class())->$action(...array_slice($m, 1));
        }
        throw new HttpException($allowed ? 405 : 404, $allowed ? 'Método não permitido.' : 'Página não encontrada.');
    }
}
