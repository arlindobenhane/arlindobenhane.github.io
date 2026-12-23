<?php
declare(strict_types=1);

namespace App\Controllers;

use App\Core\{HttpException, Request, Response, Session, View};
use App\Services\{Audit, IntegrationManager};

final class IntegrationController
{
    public function index(): string
    {
        $groups = [];
        foreach (config('integrations') as $slug => $def) {
            $row = IntegrationManager::row($slug) ?? [];
            $def += ['row' => $row, 'configured' => IntegrationManager::isConfigured($slug), 'has' => array_keys(IntegrationManager::credentials($slug))];
            $groups[$def['group']][$slug] = $def;
        }
        return View::page('integrations', ['title' => 'Integrations', 'nav' => 'integrations', 'groups' => $groups]);
    }

    private function check(string $slug): void
    {
        config("integrations.$slug") ?? throw new HttpException(404, 'Integração desconhecida.');
    }

    public function save(string $slug): string
    {
        $this->check($slug);
        $limit = Request::int('daily_limit');
        IntegrationManager::save($slug, Request::arr('cred'), Request::str('enabled') === '1', $limit > 0 ? $limit : null);
        Audit::log('integration.saved', $slug);
        if (IntegrationManager::isConfigured($slug)) {
            $r = IntegrationManager::test($slug);
            Session::flash($r['ok'] ? 'ok' : 'error', config("integrations.$slug.name") . ': ' . $r['message']);
        } else {
            Session::flash('ok', 'Configuração guardada.');
        }
        Response::redirect('integrations#' . $slug);
    }

    public function test(string $slug): string
    {
        $this->check($slug);
        $r = IntegrationManager::test($slug);
        Audit::log('integration.tested', $slug, $r['message']);
        Session::flash($r['ok'] ? 'ok' : 'error', config("integrations.$slug.name") . ': ' . $r['message']);
        Response::redirect('integrations#' . $slug);
    }

    public function clear(string $slug): string
    {
        $this->check($slug);
        IntegrationManager::clear($slug);
        Audit::log('integration.cleared', $slug);
        Session::flash('ok', 'Credenciais removidas.');
        Response::redirect('integrations#' . $slug);
    }
}
