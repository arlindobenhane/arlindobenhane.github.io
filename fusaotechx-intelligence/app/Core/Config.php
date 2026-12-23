<?php
declare(strict_types=1);

namespace App\Core;

/** Lê .env e config/*.php. Chaves no formato "ficheiro.chave.subchave". */
final class Config
{
    private static array $env = [];
    private static array $files = [];

    public static function loadEnv(string $file): void
    {
        if (!is_file($file)) {
            return;
        }
        foreach (file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#' || !str_contains($line, '=')) {
                continue;
            }
            [$key, $value] = array_map('trim', explode('=', $line, 2));
            if (strlen($value) >= 2 && $value[0] === '"' && $value[-1] === '"') {
                $value = stripcslashes(substr($value, 1, -1));
            }
            self::$env[$key] = $value;
        }
    }

    public static function env(string $key, ?string $default = null): ?string
    {
        return self::$env[$key] ?? $default;
    }

    public static function get(string $key, mixed $default = null): mixed
    {
        $parts = explode('.', $key);
        $file = array_shift($parts);
        if (!isset(self::$files[$file])) {
            $path = base_path("config/$file.php");
            self::$files[$file] = is_file($path) ? require $path : [];
        }
        $value = self::$files[$file];
        foreach ($parts as $part) {
            if (!is_array($value) || !array_key_exists($part, $value)) {
                return $default;
            }
            $value = $value[$part];
        }
        return $value;
    }
}
