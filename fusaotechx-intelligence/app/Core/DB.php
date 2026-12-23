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
        // Os alojamentos partilhados recusam ligações por instantes quando há muitos pedidos ao mesmo tempo.
        for ($i = 0; self::$pdo === null; $i++) {
            try {
                self::$pdo = self::connect(config('app.db'));
            } catch (\PDOException $e) {
                if ($i >= 4 || in_array((int) $e->getCode(), [1044, 1045, 1049], true)) {
                    throw $e;
                }
                usleep(200000 * (2 ** $i) + random_int(0, 150000));
            }
        }
        return self::$pdo;
    }

    public static function q(string $sql, array $params = []): PDOStatement
    {
        $params = array_map(static fn ($v) => is_bool($v) ? (int) $v : $v, $params);
        $inTransaction = self::pdo()->inTransaction();
        try {
            $st = self::pdo()->prepare($sql);
            $st->execute($params);
        } catch (\PDOException $e) {
            // 2006: o servidor fechou a ligação parada durante uma consulta externa longa. O comando não chegou a correr.
            if (($e->errorInfo[1] ?? 0) !== 2006 || $inTransaction) {
                throw $e;
            }
            self::$pdo = null;
            $st = self::pdo()->prepare($sql);
            $st->execute($params);
        }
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
