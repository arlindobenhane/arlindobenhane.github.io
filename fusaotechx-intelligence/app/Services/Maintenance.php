<?php
declare(strict_types=1);

namespace App\Services;

use App\Core\DB;

final class Maintenance
{
    /** Exportação SQL por PDO: o alojamento partilhado raramente permite mysqldump. Não inclui os ficheiros de evidência. */
    public static function backup(): string
    {
        @set_time_limit(300);
        $file = storage_path('backups/ftxi-' . date('Ymd-His') . '-' . bin2hex(random_bytes(4)) . '.sql.gz');
        $gz = gzopen($file, 'wb6');
        $pdo = DB::pdo();
        gzwrite($gz, "SET NAMES utf8mb4;\nSET FOREIGN_KEY_CHECKS=0;\n");
        foreach ($pdo->query('SHOW TABLES')->fetchAll(\PDO::FETCH_COLUMN) as $t) {
            if (in_array($t, ['source_cache', 'rate_limits'], true)) {
                continue;
            }
            gzwrite($gz, "DROP TABLE IF EXISTS `$t`;\n" . $pdo->query("SHOW CREATE TABLE `$t`")->fetch(\PDO::FETCH_NUM)[1] . ";\n");
            foreach ($pdo->query("SELECT * FROM `$t`", \PDO::FETCH_NUM) as $row) {
                gzwrite($gz, "INSERT INTO `$t` VALUES (" . implode(',', array_map(static fn ($v) => $v === null ? 'NULL' : $pdo->quote((string) $v), $row)) . ");\n");
            }
        }
        gzwrite($gz, "SET FOREIGN_KEY_CHECKS=1;\n");
        gzclose($gz);
        chmod($file, 0640);
        $all = glob(storage_path('backups/*.sql.gz')) ?: [];
        foreach (array_slice($all, 0, max(0, count($all) - (int) Settings::get('backup_keep'))) as $old) {
            unlink($old);
        }
        return $file;
    }

    /** @return array<string,int> */
    public static function cleanup(): array
    {
        $n = ['investigações expiradas' => 0, 'cache' => 0, 'ficheiros temporários' => 0];
        foreach (DB::all('SELECT id, reference FROM investigations WHERE retention_until < CURDATE()') as $i) {
            FileStore::deleteInvestigation((int) $i['id']);
            DB::q('DELETE FROM investigations WHERE id = ?', [$i['id']]);
            Audit::log('investigation.expired', $i['reference'], 'Eliminada pela política de retenção');
            $n['investigações expiradas']++;
        }
        $n['cache'] = DB::q('DELETE FROM source_cache WHERE expires_at < NOW()')->rowCount();
        DB::q('DELETE FROM rate_limits WHERE expires_at < NOW()');
        foreach ([['cache/media-*', 7], ['logs/*.log', 60], ['sessions/sess_*', 2]] as [$glob, $days]) {
            foreach (glob(storage_path($glob)) ?: [] as $f) {
                if (filemtime($f) < time() - 86400 * $days) {
                    @unlink($f);
                    $n['ficheiros temporários']++;
                }
            }
        }
        return $n;
    }
}
