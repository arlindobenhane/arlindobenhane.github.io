<?php
declare(strict_types=1);

namespace App\Core;

final class View
{
    public static function make(string $view, array $data = []): string
    {
        extract($data, EXTR_SKIP);
        ob_start();
        require base_path('resources/views/' . $view . '.php');
        return (string) ob_get_clean();
    }

    public static function page(string $view, array $data = [], string $layout = 'app'): string
    {
        $data['content'] = self::make($view, $data);
        return self::make('layouts/' . $layout, $data);
    }
}
