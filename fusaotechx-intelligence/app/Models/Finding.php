<?php
declare(strict_types=1);

namespace App\Models;

use App\Core\{DB, HttpException};

final class Finding
{
    public static function find(int $id, bool $write = false): array
    {
        $f = DB::one('SELECT * FROM findings WHERE id = ?', [$id]) ?? throw new HttpException(404, 'Resultado não encontrado.');
        Investigation::find((int) $f['investigation_id'], $write);
        return $f;
    }

    public static function forInvestigation(int $inv): array
    {
        return DB::all("SELECT f.*, n.value ivalue, n.type itype, e.id evidence_id, e.uid evidence_uid FROM findings f
            LEFT JOIN indicators n ON n.id = f.indicator_id LEFT JOIN evidence e ON e.finding_id = f.id
            WHERE f.investigation_id = ? ORDER BY (f.review = 'discarded'), (f.review = 'relevant') DESC, FIELD(f.severity,'high','medium','low','none'), FIELD(f.assertion,'fact','indication','unverified','hypothesis'), f.id LIMIT 600", [$inv]);
    }

    public static function recentByModules(array $modules, int $limit = 20): array
    {
        [$w, $p] = Investigation::scope();
        $in = rtrim(str_repeat('?,', count($modules)), ',');
        return DB::all("SELECT f.*, n.value ivalue, n.type itype, i.reference, NULL evidence_id, NULL evidence_uid FROM findings f JOIN investigations i ON i.id = f.investigation_id LEFT JOIN indicators n ON n.id = f.indicator_id
            WHERE f.module IN ($in) AND f.category <> 'manual' AND $w ORDER BY f.id DESC LIMIT $limit", [...$modules, ...$p]);
    }
}
