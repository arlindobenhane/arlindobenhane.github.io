<?php
declare(strict_types=1);

namespace App\Controllers;

use App\Core\{Auth, DB, HttpException, RateLimiter, Request, Response, Session, View};
use App\Services\{Audit, Settings};

final class SettingsController
{
    public function index(): string
    {
        return View::page('settings', ['title' => 'Definições', 'nav' => 'settings',
            'users' => Auth::isAdmin() ? DB::all('SELECT id, name, email, role, is_active, last_login_at FROM users ORDER BY id') : [],
            'cron' => (string) DB::val("SELECT value FROM settings WHERE name = 'cron_last_run'"),
            'backups' => Auth::isAdmin() ? array_map(static fn ($f) => ['name' => basename($f), 'size' => filesize($f), 'date' => date('Y-m-d H:i:s', filemtime($f))], array_reverse(glob(storage_path('backups/*.sql.gz')) ?: [])) : []]);
    }

    public function save(): string
    {
        $v = [
            'org_name' => Request::str('org_name', '', 120) ?: Settings::DEFAULTS['org_name'],
            'default_region' => preg_match('/^[A-Z]{2}$/', strtoupper(Request::str('default_region'))) ? strtoupper(Request::str('default_region')) : 'MZ',
            'max_depth' => (string) max(0, min(3, Request::int('max_depth'))),
            'max_pivots' => (string) max(0, min(40, Request::int('max_pivots'))),
            'retention_days' => (string) max(1, min(3650, Request::int('retention_days'))),
            'backup_keep' => (string) max(1, min(60, Request::int('backup_keep'))),
            'report_footer' => Request::str('report_footer', '', 300),
        ];
        foreach ($v as $k => $x) {
            Settings::set($k, $x);
        }
        Audit::log('settings.saved', null, $v);
        Session::flash('ok', 'Definições guardadas.');
        Response::redirect('settings');
    }

    public function password(): string
    {
        $row = DB::one('SELECT * FROM users WHERE id = ?', [Auth::id()]);
        $new = (string) ($_POST['new'] ?? '');
        if (!RateLimiter::hit('pw:' . Auth::id(), 6, 900)) {
            $error = 'Demasiadas tentativas. Aguarde 15 minutos.';
        } elseif (!password_verify((string) ($_POST['current'] ?? ''), $row['password_hash'])) {
            $error = 'A palavra-passe atual está incorreta.';
        } else {
            $error = $new !== ($_POST['repeat'] ?? '') ? 'As palavras-passe novas não coincidem.' : Auth::passwordError($new);
        }
        if ($error) {
            Session::flash('error', $error);
        } else {
            $row['session_version']++;
            DB::update('users', ['password_hash' => Auth::hash($new), 'session_version' => $row['session_version']], $row['id']);
            Auth::login($row);
            Audit::log('user.password_changed', $row['email']);
            Session::flash('ok', 'Palavra-passe alterada. As outras sessões foram terminadas.');
        }
        Response::redirect('settings#conta');
    }

    public function createUser(): string
    {
        $email = mb_strtolower(Request::str('email', '', 190));
        $role = Request::str('role');
        $pass = (string) ($_POST['password'] ?? '');
        $error = match (true) {
            Request::str('name') === '' => 'Indique o nome.',
            !filter_var($email, FILTER_VALIDATE_EMAIL) => 'Email inválido.',
            !in_array($role, ['admin', 'investigator', 'viewer'], true) => 'Perfil inválido.',
            (bool) DB::val('SELECT 1 FROM users WHERE email = ?', [$email]) => 'Já existe um utilizador com esse email.',
            default => Auth::passwordError($pass),
        };
        if ($error) {
            Session::flash('error', $error);
        } else {
            DB::insert('users', ['name' => Request::str('name', '', 120), 'email' => $email, 'password_hash' => Auth::hash($pass), 'role' => $role]);
            Audit::log('user.created', $email, $role);
            Session::flash('ok', "Conta de $email criada.");
        }
        Response::redirect('settings#utilizadores');
    }

    public function updateUser(string $id): string
    {
        $u = DB::one('SELECT * FROM users WHERE id = ?', [$id]) ?? throw new HttpException(404, 'Utilizador não encontrado.');
        if ((int) $id === Auth::id()) {
            Session::flash('error', 'Não pode alterar o seu próprio perfil ou estado, para não ficar sem administrador.');
            Response::redirect('settings#utilizadores');
        }
        $data = ['role' => in_array(Request::str('role'), ['admin', 'investigator', 'viewer'], true) ? Request::str('role') : $u['role'], 'is_active' => (int) (Request::str('is_active') === '1'), 'session_version' => $u['session_version'] + 1];
        $pass = (string) ($_POST['password'] ?? '');
        if ($pass !== '') {
            if ($error = Auth::passwordError($pass)) {
                Session::flash('error', $error);
                Response::redirect('settings#utilizadores');
            }
            $data['password_hash'] = Auth::hash($pass);
        }
        DB::update('users', $data, $id);
        Audit::log('user.updated', $u['email'], ['perfil' => $data['role'], 'ativo' => $data['is_active'], 'palavra_passe' => $pass !== '' ? 'redefinida' : 'mantida']);
        Session::flash('ok', "Conta de {$u['email']} atualizada.");
        Response::redirect('settings#utilizadores');
    }

    public function backup(): string
    {
        $f = \App\Services\Maintenance::backup();
        Audit::log('backup.created', basename($f));
        Session::flash('ok', 'Cópia de segurança criada: ' . basename($f));
        Response::redirect('settings#manutencao');
    }

    public function downloadBackup(string $name): string
    {
        if (!preg_match('/^ftxi-[\w-]+\.sql\.gz$/', $name)) {
            throw new HttpException(404, 'Cópia não encontrada.');
        }
        Audit::log('backup.downloaded', $name);
        Response::file(storage_path("backups/$name"), 'application/gzip', $name);
    }
}
