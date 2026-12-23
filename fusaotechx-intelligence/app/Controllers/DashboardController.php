<?php
declare(strict_types=1);

namespace App\Controllers;

use App\Core\{Auth, DB, View};
use App\Models\Investigation;

final class DashboardController
{
    public function index(): string
    {
        [$w, $p] = Investigation::scope();
        $by = array_column(DB::all("SELECT i.status, COUNT(*) n FROM investigations i WHERE $w GROUP BY i.status", $p), 'n', 'status');
        $count = static fn (string $t, string $x = '') => (int) DB::val("SELECT COUNT(*) FROM $t x JOIN investigations i ON i.id = x.investigation_id WHERE $w $x", $p);
        $days = [];
        for ($d = 29; $d >= 0; $d--) {
            $days[date('Y-m-d', strtotime("-$d days"))] = 0;
        }
        foreach (DB::all("SELECT DATE(i.created_at) d, COUNT(*) n FROM investigations i WHERE $w AND i.created_at >= DATE_SUB(CURDATE(), INTERVAL 29 DAY) GROUP BY d", $p) as $r) {
            $days[$r['d']] = (int) $r['n'];
        }
        $points = [];
        foreach (DB::all("SELECT f.data, f.title, n.value, i.id, i.reference FROM findings f JOIN investigations i ON i.id = f.investigation_id LEFT JOIN indicators n ON n.id = f.indicator_id
            WHERE f.category = 'geolocalizacao' AND $w ORDER BY f.id DESC LIMIT 200", $p) as $f) {
            $d = json_decode((string) $f['data'], true);
            if (isset($d['lat'], $d['lon'])) {
                $points[] = ['lat' => (float) $d['lat'], 'lon' => (float) $d['lon'], 'label' => $f['value'], 'place' => $f['title'], 'id' => (int) $f['id'], 'ref' => $f['reference']];
            }
        }
        return View::page('dashboard', [
            'title' => 'Visão geral', 'nav' => 'overview',
            'by' => $by, 'total' => array_sum($by), 'days' => $days, 'points' => $points,
            'indicators' => $count('indicators'), 'evidence' => $count('evidence'),
            'alerts' => DB::all("SELECT f.id, f.title, f.severity, f.source_name, f.created_at, n.value, i.id inv, i.reference FROM findings f JOIN investigations i ON i.id = f.investigation_id LEFT JOIN indicators n ON n.id = f.indicator_id
                WHERE f.severity IN ('high','medium') AND f.acknowledged_at IS NULL AND f.review <> 'discarded' AND $w ORDER BY FIELD(f.severity,'high','medium'), f.id DESC LIMIT 7", $p),
            'alertCount' => $count('findings', "AND x.severity IN ('high','medium') AND x.acknowledged_at IS NULL AND x.review <> 'discarded'"),
            'types' => DB::all("SELECT x.type, COUNT(*) n FROM indicators x JOIN investigations i ON i.id = x.investigation_id WHERE $w GROUP BY x.type ORDER BY n DESC LIMIT 8", $p),
            'recent' => Investigation::search('', '', 1, 6)['rows'],
            'activity' => Auth::isAdmin() ? DB::all('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 8') : DB::all('SELECT * FROM audit_logs WHERE user_id = ? ORDER BY id DESC LIMIT 8', [Auth::id()]),
            'lastCron' => (string) DB::val("SELECT value FROM settings WHERE name = 'cron_last_run'"),
        ]);
    }
}
