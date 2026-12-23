<?php
declare(strict_types=1);

namespace App\Controllers;

use App\Core\{Auth, DB, HttpException, RateLimiter, Request, Response, Session, View};
use App\Engines\{CollectContext, CollectorRegistry, InvestigationEngine, Rules};
use App\Models\{Finding, Investigation};
use App\Services\{Audit, FileStore, IndicatorParser, TextIndicators};
use InvalidArgumentException;

final class InvestigationController
{
    public function index(): string
    {
        $q = Request::str('q', '', 120);
        $status = Request::str('status');
        return View::page('investigations/index', ['title' => 'As minhas investigações', 'nav' => 'investigations', 'q' => $q, 'status' => $status] + Investigation::search($q, $status, Request::int('page', 1)));
    }

    public function create(): string
    {
        $old = $_SESSION['_old'] ?? [];
        unset($_SESSION['_old']);
        return View::page('investigations/create', ['title' => 'Nova investigação', 'nav' => 'new', 'old' => $old]);
    }

    public function store(): string
    {
        // Um envio maior do que post_max_size chega sem dados: o CSRF já o teria recusado com outra mensagem.
        $back = in_array(Request::str('back'), ['search', 'module/email', 'module/phone', 'module/domain', 'module/ip', 'module/image', 'module/social', 'module/threat'], true) ? Request::str('back') : 'investigations/new';
        try {
            if (!RateLimiter::hit('inv:' . Auth::id(), 40, 3600)) {
                throw new InvalidArgumentException('Atingiu o limite de 40 investigações por hora.');
            }
            if (Request::str('purpose') === '') {
                throw new InvalidArgumentException('Indique a finalidade da investigação. É guardada no relatório.');
            }
            if (Request::str('accept') !== '1') {
                throw new InvalidArgumentException('Confirme que está autorizado a investigar estes elementos.');
            }
            $list = [];
            $types = Request::arr('type');
            foreach (array_slice(Request::arr('value'), 0, 20) as $i => $v) {
                if (is_string($v) && trim($v) !== '') {
                    $n = IndicatorParser::normalize(is_string($types[$i] ?? null) ? $types[$i] : 'auto', utf8($v));
                    $list[$n['type'] . '|' . $n['value']] = $n;
                }
            }
            $files = [];
            foreach (array_slice(FileStore::uploaded('files'), 0, 10) as $f) {
                $files[] = ['file' => $f, 'info' => FileStore::inspect($f)];
            }
            $id = (new InvestigationEngine())->create(Auth::id(), ['title' => Request::str('title', '', 200), 'objective' => Request::str('objective'), 'legal_basis' => Request::str('purpose', '', 255)], array_values($list), $files);
        } catch (InvalidArgumentException $e) {
            $_SESSION['_old'] = ['title' => Request::str('title'), 'objective' => Request::str('objective'), 'purpose' => Request::str('purpose'), 'type' => Request::arr('type'), 'value' => Request::arr('value')];
            Session::flash('error', $e->getMessage());
            Response::redirect($back);
        }
        Audit::log('investigation.created', DB::val('SELECT reference FROM investigations WHERE id = ?', [$id]), ['indicadores' => count($list), 'ficheiros' => count($files), 'finalidade' => Request::str('purpose', '', 255)]);
        Response::redirect("investigations/$id");
    }

    public function show(string $id): string
    {
        $inv = Investigation::find((int) $id);
        $indicators = DB::all('SELECT n.*, f.kind, f.mime, f.original_name FROM indicators n LEFT JOIN files f ON f.id = n.file_id WHERE n.investigation_id = ? ORDER BY n.depth, n.id', [$id]);
        foreach ($indicators as &$n) {
            $n['rules'] = Rules::matching($n['type'], $n['value'], (int) $n['depth']);
        }
        return View::page('investigations/show', [
            'title' => $inv['reference'], 'nav' => 'investigations', 'inv' => $inv, 'indicators' => $indicators,
            'tasks' => self::tasks((int) $id), 'findings' => Finding::forInvestigation((int) $id),
            'analysis' => json_decode((string) $inv['analysis'], true),
            'evidence' => DB::all('SELECT * FROM evidence WHERE investigation_id = ? ORDER BY id', [$id]),
            'reports' => DB::all('SELECT r.*, u.name FROM reports r LEFT JOIN users u ON u.id = r.user_id WHERE r.investigation_id = ? ORDER BY r.id DESC', [$id]),
            'derivatives' => DB::all("SELECT id FROM files WHERE investigation_id = ? AND kind = 'derivative'", [$id]),
            'wide' => true,
        ]);
    }

    private static function tasks(int $id): array
    {
        return array_map(static function ($t) {
            $t['source'] = CollectorRegistry::get($t['collector'])?->source() ?? $t['collector'];
            return $t;
        }, DB::all('SELECT t.*, n.value, n.type FROM tasks t JOIN indicators n ON n.id = t.indicator_id WHERE t.investigation_id = ? ORDER BY n.depth, n.id, t.priority, t.id', [$id]));
    }

    /** Executa uma tarefa e devolve o estado. A página chama-o em ciclo, por isso o cron não é indispensável. */
    public function tick(string $id): string
    {
        $inv = Investigation::find((int) $id);
        session_write_close();
        ignore_user_abort(true);
        @set_time_limit(120);
        $ran = false;
        if (Auth::canWrite() && in_array($inv['status'], ['pending', 'processing'], true)) {
            \App\Services\TaskScheduler::releaseStale();
            $engine = new InvestigationEngine();
            $ran = $engine->step((int) $id);
            if (!$ran) {
                $engine->refresh((int) $id);
            }
        }
        $inv = Investigation::find((int) $id);
        Response::json([
            'ran' => $ran, 'status' => $inv['status'], 'label' => status_label($inv['status']), 'progress' => (int) $inv['progress'],
            'findings' => (int) DB::val('SELECT COUNT(*) FROM findings WHERE investigation_id = ?', [$id]),
            'tasks' => array_map(static fn ($t) => ['id' => (int) $t['id'], 'status' => $t['status'], 'outcome' => $t['outcome'] ? outcome_label($t['outcome']) : null, 'message' => $t['message'], 'source' => $t['source'], 'value' => excerpt($t['value'], 60)], self::tasks((int) $id)),
        ]);
    }

    public function addIndicator(string $id): string
    {
        $inv = Investigation::find((int) $id, true);
        try {
            $n = IndicatorParser::normalize(Request::str('type', 'auto'), Request::str('value', '', 200000));
            $new = (new InvestigationEngine())->addIndicator((int) $id, $n['type'], $n['value'], 'suggested', 'Acrescentado pelo investigador');
            if ($new) {
                DB::update('investigations', ['status' => 'pending', 'completed_at' => null], $id);
                Audit::log('indicator.added', $inv['reference'], $n['type'] . ': ' . excerpt($n['value'], 200));
                Session::flash('ok', 'Indicador acrescentado. As consultas vão começar.');
            } else {
                Session::flash('error', 'Esse indicador já faz parte da investigação.');
            }
        } catch (InvalidArgumentException $e) {
            Session::flash('error', $e->getMessage());
        }
        Response::redirect("investigations/$id");
    }

    /** Recebe o texto reconhecido no browser (Tesseract.js) e extrai indicadores dele. */
    public function ocr(string $id): string
    {
        $inv = Investigation::find((int) $id, true);
        $file = DB::one("SELECT * FROM files WHERE id = ? AND investigation_id = ? AND kind = 'image'", [Request::int('file'), $id]) ?? throw new HttpException(404, 'Imagem não encontrada.');
        $text = Request::str('text', '', 100000);
        if (mb_strlen($text) < 3) {
            Response::json(['error' => 'Não foi reconhecido texto na imagem.'], 422);
        }
        $ind = DB::one('SELECT * FROM indicators WHERE file_id = ?', [$file['id']]);
        DB::insert('findings', [
            'investigation_id' => $id, 'indicator_id' => $ind['id'] ?? null, 'module' => 'image', 'category' => 'ocr', 'title' => 'Texto reconhecido na imagem', 'description' => $text,
            'data' => to_json(['confianca' => Request::int('confidence'), 'ficheiro' => (int) $file['id']]), 'source_name' => 'Tesseract.js (OCR no browser)', 'assertion' => 'indication',
            'fingerprint' => hash('sha256', 'ocr|' . $file['id'] . '|' . $text), 'queried_at' => date('Y-m-d H:i:s'),
        ], true);
        $image = CollectContext::saveEntity((int) $id, 'image', $ind['value'] ?? $file['original_name']);
        foreach (array_intersect_key(TextIndicators::extract($text), array_flip(['url', 'domain', 'ip', 'email', 'phone'])) as $type => $values) {
            foreach (array_slice($values, 0, 20) as $v) {
                DB::insert('relations', ['investigation_id' => $id, 'from_id' => $image, 'to_id' => CollectContext::saveEntity((int) $id, $type, $v), 'type' => 'mostra o texto', 'explanation' => 'O OCR leu este elemento na imagem. Confirme no original.', 'source_name' => 'Tesseract.js (OCR no browser)', 'assertion' => 'indication'], true);
            }
        }
        if ((new InvestigationEngine())->addIndicator((int) $id, 'text', $text, 'suggested', 'OCR de ' . excerpt($file['original_name'], 150))) {
            DB::update('investigations', ['status' => 'pending', 'completed_at' => null], $id);
        }
        Audit::log('image.ocr', $inv['reference'], $file['original_name']);
        Response::json(['ok' => true]);
    }

    public function retry(string $id): string
    {
        $inv = Investigation::find((int) $id, true);
        $n = (new InvestigationEngine())->retry((int) $id);
        Audit::log('investigation.retry', $inv['reference'], "$n tarefas");
        Session::flash($n ? 'ok' : 'error', $n ? "$n consultas voltaram à fila." : 'Não há consultas por repetir.');
        Response::redirect("investigations/$id");
    }

    public function analyse(string $id): string
    {
        Investigation::find((int) $id, true);
        (new InvestigationEngine())->finalize((int) $id, false);
        Session::flash('ok', 'Análise atualizada.');
        Response::redirect("investigations/$id");
    }

    public function review(string $id): string
    {
        $f = Finding::find((int) $id, true);
        $action = Request::str('action');
        $data = match ($action) {
            'relevant', 'discarded', 'open' => ['review' => $action],
            'acknowledge' => ['acknowledged_at' => date('Y-m-d H:i:s')],
            default => throw new HttpException(422, 'Ação inválida.'),
        };
        DB::update('findings', $data, $id);
        InvestigationEngine::settleStatus((int) $f['investigation_id']);
        Audit::log("finding.$action", 'resultado ' . $id, $f['title']);
        Response::json(['ok' => true]);
    }

    public function destroy(string $id): string
    {
        $inv = Investigation::find((int) $id, true);
        if (Request::str('confirm') !== $inv['reference']) {
            Session::flash('error', 'A referência escrita não corresponde. Nada foi eliminado.');
            Response::redirect("investigations/$id");
        }
        FileStore::deleteInvestigation((int) $id);
        DB::q('DELETE FROM investigations WHERE id = ?', [$id]);
        Audit::log('investigation.deleted', $inv['reference'], $inv['title']);
        Session::flash('ok', "{$inv['reference']} foi eliminada, incluindo ficheiros e relatórios.");
        Response::redirect('investigations');
    }
}
