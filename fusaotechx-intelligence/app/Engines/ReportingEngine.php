<?php
declare(strict_types=1);

namespace App\Engines;

use App\Core\{DB, View};
use App\Services\{MediaProxy, Settings};
use Dompdf\{Dompdf, Options};

final class ReportingEngine
{
    private const MAX_FINDINGS = 150;

    public function generate(int $inv, ?int $userId, bool $automatic = false): int
    {
        @ini_set('memory_limit', '512M');
        @set_time_limit(120);
        $html = View::make('report/pdf', $this->data($inv));
        $tmp = storage_path('cache/dompdf');
        if (!is_dir($tmp)) {
            mkdir($tmp, 0750, true);
        }
        $o = new Options();
        $o->setIsRemoteEnabled(false); // dados externos nunca provocam pedidos de rede durante a composição
        $o->setIsPhpEnabled(false);
        $o->setIsJavascriptEnabled(false);
        $o->setDefaultFont('DejaVu Sans');
        $o->setFontDir($tmp);
        $o->setFontCache($tmp);
        $o->setTempDir($tmp);
        $o->setChroot([base_path('public/assets')]);
        $pdf = new Dompdf($o);
        $pdf->loadHtml($html, 'UTF-8');
        $pdf->setPaper('A4');
        $pdf->render();
        $ref = DB::val('SELECT reference FROM investigations WHERE id = ?', [$inv]);
        $font = $pdf->getFontMetrics()->getFont('DejaVu Sans');
        $pdf->getCanvas()->page_text(42, 812, "$ref  ·  " . Settings::get('org_name'), $font, 7, [0.42, 0.44, 0.52]);
        $pdf->getCanvas()->page_text(500, 812, 'Página {PAGE_NUM} de {PAGE_COUNT}', $font, 7, [0.42, 0.44, 0.52]);
        $bin = $pdf->output();

        if ($automatic) { // mantém apenas o relatório automático mais recente
            foreach (DB::all('SELECT id, filename FROM reports WHERE investigation_id = ? AND automatic = 1', [$inv]) as $old) {
                @unlink(storage_path('reports/' . $old['filename']));
                DB::q('DELETE FROM reports WHERE id = ?', [$old['id']]);
            }
        }
        $name = $ref . '-' . date('Ymd-His') . '-' . bin2hex(random_bytes(3)) . '.pdf';
        file_put_contents(storage_path("reports/$name"), $bin);
        return DB::insert('reports', ['investigation_id' => $inv, 'user_id' => $userId, 'filename' => $name, 'size' => strlen($bin), 'sha256' => hash('sha256', $bin), 'automatic' => (int) $automatic]);
    }

    public function data(int $inv): array
    {
        $i = DB::one('SELECT i.*, u.name author FROM investigations i JOIN users u ON u.id = i.user_id WHERE i.id = ?', [$inv]);
        $all = DB::all("SELECT f.*, n.value ivalue, n.type itype FROM findings f LEFT JOIN indicators n ON n.id = f.indicator_id WHERE f.investigation_id = ? AND f.review <> 'discarded'
            ORDER BY (f.review = 'relevant') DESC, FIELD(f.severity,'high','medium','low','none'), FIELD(f.assertion,'fact','indication','hypothesis','unverified'), f.id", [$inv]);
        $images = [];
        foreach (DB::all("SELECT * FROM files WHERE investigation_id = ? AND kind = 'image' LIMIT 6", [$inv]) as $f) {
            if ($t = self::thumb(storage_path($f['stored_path']))) {
                $images[] = ['src' => $t, 'caption' => $f['original_name'], 'source' => 'Fornecida pelo investigador', 'url' => null];
            }
        }
        foreach ($all as $f) {
            if ($f['image_url'] && count($images) < 12 && ($p = MediaProxy::thumbnail($f['image_url']))) {
                $images[] = ['src' => 'data:image/jpeg;base64,' . base64_encode((string) file_get_contents($p)), 'caption' => $f['title'], 'source' => $f['source_name'], 'url' => $f['source_url']];
            }
        }
        return [
            'i' => $i, 'a' => json_decode((string) $i['analysis'], true) ?: [],
            'indicators' => DB::all('SELECT * FROM indicators WHERE investigation_id = ? ORDER BY depth, id', [$inv]),
            'findings' => array_slice($all, 0, self::MAX_FINDINGS), 'omitted' => max(0, count($all) - self::MAX_FINDINGS), 'images' => $images,
            'sources' => DB::all('SELECT source_name, outcome, COUNT(*) n, MAX(created_at) last_at FROM source_log WHERE investigation_id = ? GROUP BY source_name, outcome ORDER BY source_name', [$inv]),
            'relations' => DB::all('SELECT r.*, a.label a_label, b.label b_label FROM relations r JOIN entities a ON a.id = r.from_id JOIN entities b ON b.id = r.to_id WHERE r.investigation_id = ? ORDER BY r.assertion, r.id LIMIT 80', [$inv]),
            'evidence' => DB::all('SELECT * FROM evidence WHERE investigation_id = ? ORDER BY id LIMIT 200', [$inv]),
            'partial' => (int) DB::val("SELECT COUNT(*) FROM tasks WHERE investigation_id = ? AND status IN ('failed','pending','processing')", [$inv]) > 0,
        ];
    }

    private static function thumb(string $path): ?string
    {
        $img = is_file($path) ? @imagecreatefromstring((string) file_get_contents($path)) : false;
        if (!$img) {
            return null;
        }
        $w = min(480, imagesx($img));
        $s = imagescale($img, $w);
        ob_start();
        imagejpeg($s, null, 82);
        return 'data:image/jpeg;base64,' . base64_encode((string) ob_get_clean());
    }
}
