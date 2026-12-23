<?php
declare(strict_types=1);

namespace App\Core;

use PDO;
use PDOStatement;

/** Acesso à base de dados. Só prepared statements reais (sem emulação). */
final class DB
{
    private static ?PDO $pdo = null;

    public static function connect(array $cfg): PDO
    {
        $dsn = sprintf('mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4', $cfg['host'], $cfg['port'], $cfg['name']);
        $pdo = new PDO($dsn, $cfg['user'], $cfg['pass'], [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
            PDO::ATTR_TIMEOUT => 8,
        ]);
        $pdo->exec("SET time_zone = '" . date('P') . "', sql_mode = 'STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION'");
        return $pdo;
    }

    public static function use(PDO $pdo): void
    {
        self::$pdo = $pdo;
    }

    public static function pdo(): PDO
    {
        return self::$pdo ??= self::connect(config('app.db'));
    }

    public static function q(string $sql, array $params = []): PDOStatement
    {
        $st = self::pdo()->prepare($sql);
        $st->execute(array_map(static fn ($v) => is_bool($v) ? (int) $v : $v, $params));
        return $st;
    }

    public static function all(string $sql, array $params = []): array
    {
        return self::q($sql, $params)->fetchAll();
    }

    public static function one(string $sql, array $params = []): ?array
    {
        return self::q($sql, $params)->fetch() ?: null;
    }

    public static function val(string $sql, array $params = []): mixed
    {
        $v = self::q($sql, $params)->fetchColumn();
        return $v === false ? null : $v;
    }

    /** Os nomes de tabela e coluna vêm sempre do código, nunca do utilizador. */
    public static function insert(string $table, array $data, bool $ignore = false): int
    {
        $cols = array_keys($data);
        $st = self::q(sprintf(
            'INSERT %sINTO `%s` (`%s`) VALUES (%s)',
            $ignore ? 'IGNORE ' : '', $table, implode('`,`', $cols), rtrim(str_repeat('?,', count($cols)), ',')
        ), array_values($data));
        return $st->rowCount() ? (int) self::pdo()->lastInsertId() : 0;
    }

    public static function update(string $table, array $data, int|string $id, string $key = 'id'): int
    {
        $set = implode(', ', array_map(static fn ($c) => "`$c` = ?", array_keys($data)));
        return self::q("UPDATE `$table` SET $set WHERE `$key` = ?", [...array_values($data), $id])->rowCount();
    }
}
