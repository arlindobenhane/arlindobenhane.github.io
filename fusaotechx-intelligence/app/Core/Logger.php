<?php
declare(strict_types=1);

namespace App\Core;

final class Logger
{
    public static function error(string $message, array $context = []): void
    {
        self::write('ERROR', $message, $context);
    }

    public static function info(string $message, array $context = []): void
    {
        self::write('INFO', $message, $context);
    }

    public static function exception(\Throwable $e): string
    {
        $id = substr(bin2hex(random_bytes(4)), 0, 8);
        self::write('ERROR', "[$id] " . $e::class . ': ' . $e->getMessage(), ['at' => $e->getFile() . ':' . $e->getLine()]);
        return $id;
    }

    private static function write(string $level, string $message, array $context): void
    {
        $line = sprintf("%s %s %s%s\n", date('c'), $level, str_replace(["\r", "\n"], ' ', $message), $context ? ' ' . to_json($context) : '');
        @file_put_contents(storage_path('logs/app-' . date('Y-m-d') . '.log'), $line, FILE_APPEND | LOCK_EX);
    }
}
