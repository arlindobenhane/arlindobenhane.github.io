<?php
declare(strict_types=1);

namespace App\Controllers;

use App\Core\{DB, Request, Response, View};
use App\Models\Investigation;

final class GraphController
{
    public function index(): string
    {
        $options = Investigation::options();
        $id = Request::int('inv', (int) ($options[0]['id'] ?? 0));
        return View::page('graph', ['title' => 'Relationship Graph', 'nav' => 'graph', 'options' => $options, 'inv' => $id ? Investigation::find($id) : null, 'wide' => true]);
    }

    public function data(string $id): string
    {
        Investigation::find((int) $id);
        $ents = DB::all('SELECT id, type, label, data, is_input FROM entities WHERE investigation_id = ? ORDER BY is_input DESC, id LIMIT 500', [$id]);
        $ids = array_flip(array_column($ents, 'id'));
        $nodes = array_map(static fn ($e) => ['data' => ['id' => 'n' . $e['id'], 'type' => $e['type'], 'typeLabel' => type_label($e['type']), 'label' => $e['label'], 'short' => excerpt(preg_replace('#^https?://(www\.)?#', '', $e['label']), 32), 'input' => (int) $e['is_input'], 'extra' => json_decode((string) $e['data'], true)]], $ents);
        $edges = [];
        foreach (DB::all('SELECT * FROM relations WHERE investigation_id = ?', [$id]) as $r) {
            if (isset($ids[$r['from_id']], $ids[$r['to_id']])) {
                $edges[] = ['data' => ['id' => 'e' . $r['id'], 'source' => 'n' . $r['from_id'], 'target' => 'n' . $r['to_id'], 'type' => $r['type'], 'why' => $r['explanation'], 'src' => $r['source_name'], 'url' => $r['source_url'], 'assertion' => $r['assertion']]];
            }
        }
        Response::json(['nodes' => $nodes, 'edges' => $edges]);
    }
}
