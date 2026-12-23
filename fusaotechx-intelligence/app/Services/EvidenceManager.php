<?php
declare(strict_types=1);

namespace App\Services;

use App\Core\{Auth, DB};

final class EvidenceManager
{
    private static function uid(): string
    {
        return 'EV-' . date('ymd') . '-' . strtoupper(bin2hex(random_bytes(4)));
    }

    public static function fromFinding(array $f, ?int $userId = null): int
    {
        $exists = DB::val('SELECT id FROM evidence WHERE finding_id = ?', [$f['id']]);
        if ($exists) {
            return (int) $exists;
        }
        $content = to_json([
            'titulo' => $f['title'], 'descricao' => $f['description'], 'dados' => json_decode((string) $f['data'], true),
            'fonte' => $f['source_name'], 'url' => $f['source_url'], 'consultado_em' => $f['queried_at'],
        ]);
        $id = DB::insert('evidence', [
            'uid' => self::uid(), 'investigation_id' => $f['investigation_id'], 'finding_id' => $f['id'],
            'type' => $f['category'], 'description' => $f['title'], 'source_name' => $f['source_name'], 'source_url' => $f['source_url'],
            'queried_at' => $f['queried_at'], 'collected_at' => date('Y-m-d H:i:s'), 'content' => $content, 'sha256' => hash('sha256', $content), 'created_by' => $userId,
        ], true);
        if ($id) {
            self::history($id, 'registada', null, null);
        }
        return $id;
    }

    public static function fromFile(int $fileId, ?int $userId): int
    {
        $f = DB::one('SELECT * FROM files WHERE id = ?', [$fileId]);
        $id = DB::insert('evidence', [
            'uid' => self::uid(), 'investigation_id' => $f['investigation_id'], 'file_id' => $fileId,
            'type' => $f['kind'] === 'image' ? 'ficheiro de imagem' : 'documento', 'description' => $f['original_name'],
            'source_name' => 'Fornecido pelo investigador', 'queried_at' => $f['created_at'], 'collected_at' => $f['created_at'],
            'sha256' => $f['sha256'], 'created_by' => $userId,
        ]);
        self::history($id, 'registada', null, $f['sha256']);
        return $id;
    }

    public static function setNotes(array $ev, string $notes): void
    {
        if ((string) $ev['notes'] !== $notes) {
            DB::update('evidence', ['notes' => $notes], $ev['id']);
            self::history((int) $ev['id'], 'observações alteradas', $ev['notes'], $notes);
        }
    }

    /** Recalcula o hash e compara-o com o registado na recolha. */
    public static function verify(array $ev): bool
    {
        $now = null;
        if ($ev['file_id']) {
            $path = storage_path((string) DB::val('SELECT stored_path FROM files WHERE id = ?', [$ev['file_id']]));
            $now = is_file($path) ? hash_file('sha256', $path) : null;
        } elseif ($ev['content'] !== null) {
            $now = hash('sha256', $ev['content']);
        }
        $ok = $now !== null && hash_equals((string) $ev['sha256'], $now);
        self::history((int) $ev['id'], $ok ? 'integridade confirmada' : 'INTEGRIDADE FALHOU', $ev['sha256'], $now);
        return $ok;
    }

    private static function history(int $id, string $action, ?string $old, ?string $new): void
    {
        DB::insert('evidence_history', [
            'evidence_id' => $id, 'user_id' => PHP_SAPI === 'cli' ? null : Auth::id(), 'action' => $action, 'old_value' => $old, 'new_value' => $new,
        ]);
    }
}
