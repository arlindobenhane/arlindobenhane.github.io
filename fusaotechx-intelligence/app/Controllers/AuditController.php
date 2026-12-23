<?php
declare(strict_types=1);

namespace App\Controllers;

use App\Core\{DB, Request, Response, Session, View};
use App\Services\Audit;

final class AuditController
{
    public function index(): string
    {
        $q = Request::str('q', '', 100);
        $like = '%' . addcslashes($q, '%_\\') . '%';
        $page = max(1, Request::int('page', 1));
        $w = $q === '' ? '1=1' : '(action LIKE ? OR target LIKE ? OR user_email LIKE ? OR ip LIKE ?)';
        $p = $q === '' ? [] : [$like, $like, $like, $like];
        $total = (int) DB::val("SELECT COUNT(*) FROM audit_logs WHERE $w", $p);
        return View::page('audit', ['title' => 'Registo de auditoria', 'nav' => 'audit', 'q' => $q, 'page' => $page, 'total' => $total, 'pages' => max(1, (int) ceil($total / 50)), 'rows' => DB::all("SELECT * FROM audit_logs WHERE $w ORDER BY id DESC LIMIT 50 OFFSET " . ($page - 1) * 50, $p)]);
    }

    public function verify(): string
    {
        $bad = Audit::verify();
        Session::flash($bad ? 'error' : 'ok', $bad ? "A cadeia de registos está quebrada a partir da linha $bad." : 'Cadeia íntegra: nenhum registo foi alterado nem removido do meio da sequência.');
        Response::redirect('audit');
    }
}
