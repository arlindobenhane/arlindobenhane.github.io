<?php
declare(strict_types=1);

namespace App\Services;

use App\Core\{Auth, DB, Request};

/** Registo de auditoria encadeado: alterar ou apagar uma linha quebra a cadeia de hashes. */
final class Audit
{
    public static function log(string $action, ?string $target = null, mixed $detail = null): void
    {
        $user = PHP_SAPI === 'cli' ? null : Auth::user();
        // Serializa a escrita para que duas ações simultâneas não partam a cadeia.
        DB::val("SELECT GET_LOCK('ftxi_audit', 5)");
        try {
            $row = [
                'user_id' => $user['id'] ?? null,
                'user_email' => $user['email'] ?? (PHP_SAPI === 'cli' ? 'sistema' : null),
                'action' => $action,
                'target' => $target === null ? null : mb_substr($target, 0, 190),
                'detail' => $detail === null ? null : (is_string($detail) ? $detail : to_json($detail)),
                'ip' => PHP_SAPI === 'cli' ? null : Request::ip(),
                'user_agent' => mb_substr(utf8($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 255) ?: null,
                'created_at' => date('Y-m-d H:i:s'),
                'prev_hash' => (string) (DB::val('SELECT row_hash FROM audit_logs ORDER BY id DESC LIMIT 1') ?? str_repeat('0', 64)),
            ];
            $row['row_hash'] = self::hash($row);
            DB::insert('audit_logs', $row);
        } finally {
            DB::val("SELECT RELEASE_LOCK('ftxi_audit')");
        }
    }

    private static function hash(array $r): string
    {
        $parts = [];
        foreach (['user_id', 'user_email', 'action', 'target', 'detail', 'ip', 'user_agent', 'created_at', 'prev_hash'] as $k) {
            $parts[] = (string) ($r[$k] ?? '');
        }
        return hash('sha256', json_encode($parts, JSON_INVALID_UTF8_SUBSTITUTE));
    }

    /** Devolve o id da primeira linha inconsistente, ou null se a cadeia estiver íntegra. */
    public static function verify(): ?int
    {
        $prev = null;
        foreach (DB::q('SELECT * FROM audit_logs ORDER BY id') as $r) {
            if (($prev !== null && $r['prev_hash'] !== $prev) || self::hash($r) !== $r['row_hash']) {
                return (int) $r['id'];
            }
            $prev = $r['row_hash'];
        }
        return null;
    }
}
