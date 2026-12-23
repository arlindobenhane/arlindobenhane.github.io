<?php
declare(strict_types=1);

namespace App\Controllers;

use App\Core\{Auth, DB, HttpException, Response, Session, View};
use App\Engines\ReportingEngine;
use App\Models\Investigation;
use App\Services\Audit;

final class ReportController
{
    public function index(): string
    {
        [$w, $p] = Investigation::scope();
        return View::page('reports', ['title' => 'Relatórios', 'nav' => 'reports', 'rows' => DB::all("SELECT r.*, i.reference, i.title, u.name FROM reports r JOIN investigations i ON i.id = r.investigation_id LEFT JOIN users u ON u.id = r.user_id WHERE $w ORDER BY r.id DESC LIMIT 200", $p)]);
    }

    public function generate(string $id): string
    {
        $inv = Investigation::find((int) $id, true);
        (new ReportingEngine())->generate((int) $id, Auth::id());
        Audit::log('report.generated', $inv['reference']);
        Session::flash('ok', 'Relatório gerado.');
        Response::redirect("investigations/$id#relatorios");
    }

    public function download(string $id): string
    {
        $r = DB::one('SELECT * FROM reports WHERE id = ?', [$id]) ?? throw new HttpException(404, 'Relatório não encontrado.');
        $inv = Investigation::find((int) $r['investigation_id']);
        Audit::log('report.downloaded', $inv['reference'], $r['filename']);
        Response::file(storage_path('reports/' . basename($r['filename'])), 'application/pdf', $r['filename']);
    }
}
