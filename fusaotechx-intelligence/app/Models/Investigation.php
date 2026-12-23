<?php
declare(strict_types=1);

namespace App\Models;

use App\Core\{Auth, DB, HttpException};

final class Investigation
{
    /** Administradores e leitores veem tudo; investigadores só veem as próprias. */
    public static function scope(string $alias = 'i'): array
    {
        $u = Auth::user();
        return in_array($u['role'], ['admin', 'viewer'], true) ? ['1=1', []] : ["$alias.user_id = ?", [$u['id']]];
    }

    public static function find(int $id, bool $write = false): array
    {
        [$w, $p] = self::scope();
        $row = DB::one("SELECT i.*, u.name author FROM investigations i JOIN users u ON u.id = i.user_id WHERE i.id = ? AND $w", [$id, ...$p]);
        if (!$row) {
            throw new HttpException(404, 'Investigação não encontrada.');
        }
        if ($write && !Auth::canWrite()) {
            throw new HttpException(403, 'O seu perfil só permite leitura.');
        }
        return $row;
    }

    public static function search(string $q = '', string $status = '', int $page = 1, int $per = 25): array
    {
        [$w, $p] = self::scope();
        if ($q !== '') {
            $like = '%' . addcslashes($q, '%_\\') . '%';
            $w .= ' AND (i.title LIKE ? OR i.reference LIKE ? OR EXISTS (SELECT 1 FROM indicators n WHERE n.investigation_id = i.id AND n.value LIKE ?))';
            array_push($p, $like, $like, $like);
        }
        if (in_array($status, ['pending', 'processing', 'completed', 'partial', 'failed', 'review'], true)) {
            $w .= ' AND i.status = ?';
            $p[] = $status;
        }
        $total = (int) DB::val("SELECT COUNT(*) FROM investigations i WHERE $w", $p);
        $rows = DB::all("SELECT i.*, u.name author, (SELECT COUNT(*) FROM findings f WHERE f.investigation_id = i.id) findings,
            (SELECT COUNT(*) FROM findings f WHERE f.investigation_id = i.id AND f.severity IN ('high','medium') AND f.acknowledged_at IS NULL AND f.review <> 'discarded') alerts,
            (SELECT GROUP_CONCAT(DISTINCT n.type ORDER BY n.id) FROM indicators n WHERE n.investigation_id = i.id AND n.origin <> 'discovered') types
            FROM investigations i JOIN users u ON u.id = i.user_id WHERE $w ORDER BY i.id DESC LIMIT $per OFFSET " . ($per * (max(1, $page) - 1)), $p);
        return ['rows' => $rows, 'total' => $total, 'pages' => max(1, (int) ceil($total / $per)), 'page' => max(1, $page)];
    }

    /** Lista curta para seletores. */
    public static function options(): array
    {
        [$w, $p] = self::scope();
        return DB::all("SELECT i.id, i.reference, i.title FROM investigations i WHERE $w ORDER BY i.id DESC LIMIT 200", $p);
    }
}
