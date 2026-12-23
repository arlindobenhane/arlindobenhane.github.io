<?php
declare(strict_types=1);

namespace App\Controllers;

use App\Core\{Request, View};
use App\Models\Investigation;

final class AssistantController
{
    public function index(): string
    {
        $options = Investigation::options();
        $id = Request::int('inv', (int) ($options[0]['id'] ?? 0));
        $inv = $id ? Investigation::find($id) : null;
        return View::page('assistant', ['title' => 'Assistente de análise', 'nav' => 'assistant', 'options' => $options, 'inv' => $inv, 'analysis' => $inv ? json_decode((string) $inv['analysis'], true) : null]);
    }
}
