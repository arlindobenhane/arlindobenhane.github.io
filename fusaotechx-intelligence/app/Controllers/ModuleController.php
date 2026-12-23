<?php
declare(strict_types=1);

namespace App\Controllers;

use App\Core\{DB, HttpException, View};
use App\Engines\CollectorRegistry;
use App\Models\{Finding, Investigation};
use App\Services\IntegrationManager;

/** Páginas dos módulos: consulta direta de um indicador e resultados recentes desse módulo. */
final class ModuleController
{
    public function search(): string
    {
        return $this->render('search');
    }

    public function show(string $slug): string
    {
        return $this->render($slug);
    }

    /** Ferramentas de código aberto integradas, com licença e origem, e diretório de ferramentas externas. */
    public function tools(): string
    {
        $bases = [];
        foreach (['nomes-whatsmyname', 'nomes-sherlock-maigret', 'tecnologias', 'firewalls', 'bibliotecas', 'segredos'] as $f) {
            $bases[$f] = count(\App\Services\OpenData::load($f));
        }
        return View::page('tools', ['title' => 'Ferramentas', 'nav' => 'tools', 't' => config('tools'), 'bases' => $bases, 'dir' => \App\Services\OpenData::load('diretorio'), 'scripts' => ['js/investigation.js', 'js/tools.js']]);
    }

    private function render(string $slug): string
    {
        $m = config("modules.$slug") ?? throw new HttpException(404, 'Módulo não encontrado.');
        $sources = [];
        foreach (CollectorRegistry::all() as $c) {
            if (in_array($c->module(), $m['modules'], true)) {
                $sources[$c->source()] = self::state($c->slug());
            }
        }
        ksort($sources);
        $old = $_SESSION['_old'] ?? [];
        unset($_SESSION['_old']);
        $extra = [];
        if ($slug === 'image') {
            [$w, $p] = Investigation::scope();
            $extra['gallery'] = DB::all("SELECT f.id, f.original_name, f.created_at, i.id inv, i.reference FROM files f JOIN investigations i ON i.id = f.investigation_id WHERE f.kind = 'image' AND $w ORDER BY f.id DESC LIMIT 24", $p);
        }
        return View::page('module', ['title' => $m['title'], 'nav' => $slug, 'm' => $m, 'slug' => $slug, 'sources' => $sources, 'old' => $old, 'findings' => Finding::recentByModules($m['modules'])] + $extra);
    }

    private static function state(string $collector): bool
    {
        [$g, $v] = explode('.', $collector, 2);
        $slug = match (true) {
            in_array($v, ['urlhaus', 'threatfox', 'bazaar'], true) => 'abusech',
            config("integrations.$v") !== null && in_array($g, ['threat', 'username'], true) => $v,
            default => null,
        };
        if ($g === 'web' && $v !== 'links') {
            return IntegrationManager::isConfigured('searxng') || IntegrationManager::isConfigured('brave');
        }
        return $slug === null || IntegrationManager::isConfigured($slug);
    }
}
