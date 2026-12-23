<?php
declare(strict_types=1);

namespace App\Controllers;

use App\Core\{Auth, DB, HttpException, Request, Response, Session, View};
use App\Models\{Finding, Investigation};
use App\Services\{Audit, EvidenceManager};

final class EvidenceController
{
    public function index(): string
    {
        [$w, $p] = Investigation::scope();
        $q = Request::str('q', '', 120);
        if ($q !== '') {
            $like = '%' . addcslashes($q, '%_\\') . '%';
            $w .= ' AND (e.uid LIKE ? OR e.description LIKE ? OR e.sha256 = ? OR i.reference LIKE ?)';
            array_push($p, $like, $like, strtolower($q), $like);
        }
        $page = max(1, Request::int('page', 1));
        $total = (int) DB::val("SELECT COUNT(*) FROM evidence e JOIN investigations i ON i.id = e.investigation_id WHERE $w", $p);
        return View::page('evidence/index', ['title' => 'Evidências digitais', 'nav' => 'evidence', 'q' => $q, 'page' => $page, 'total' => $total, 'pages' => max(1, (int) ceil($total / 40)),
            'rows' => DB::all("SELECT e.*, i.reference FROM evidence e JOIN investigations i ON i.id = e.investigation_id WHERE $w ORDER BY e.id DESC LIMIT 40 OFFSET " . ($page - 1) * 40, $p)]);
    }

    private function load(string $id, bool $write = false): array
    {
        $e = DB::one('SELECT * FROM evidence WHERE id = ?', [$id]) ?? throw new HttpException(404, 'Evidência não encontrada.');
        return $e + ['inv' => Investigation::find((int) $e['investigation_id'], $write)];
    }

    public function show(string $id): string
    {
        $e = $this->load($id);
        return View::page('evidence/show', ['title' => $e['uid'], 'nav' => 'evidence', 'ev' => $e,
            'file' => $e['file_id'] ? DB::one('SELECT * FROM files WHERE id = ?', [$e['file_id']]) : null,
            'history' => DB::all('SELECT h.*, u.name FROM evidence_history h LEFT JOIN users u ON u.id = h.user_id WHERE h.evidence_id = ? ORDER BY h.id DESC', [$id])]);
    }

    public function register(string $findingId): string
    {
        $f = Finding::find((int) $findingId, true);
        $id = EvidenceManager::fromFinding($f, Auth::id());
        Audit::log('evidence.registered', 'evidência ' . $id, $f['title']);
        Response::json(['ok' => true, 'id' => $id]);
    }

    public function notes(string $id): string
    {
        $e = $this->load($id, true);
        EvidenceManager::setNotes($e, Request::str('notes', '', 5000));
        Audit::log('evidence.notes', $e['uid']);
        Session::flash('ok', 'Observações guardadas.');
        Response::redirect("evidence/$id");
    }

    public function verify(string $id): string
    {
        $e = $this->load($id, true);
        $ok = EvidenceManager::verify($e);
        Audit::log($ok ? 'evidence.verified' : 'evidence.INTEGRITY_FAILED', $e['uid']);
        Session::flash($ok ? 'ok' : 'error', $ok ? 'Íntegra: o hash atual coincide com o da recolha.' : 'O hash atual não coincide com o da recolha. A evidência foi alterada ou o ficheiro desapareceu.');
        Response::redirect("evidence/$id");
    }
}
