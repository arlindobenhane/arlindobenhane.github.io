<?php
/* [método, caminho, [controlador, ação], middleware]. Sem middleware indicado: exige sessão iniciada. */
use App\Controllers\{AssistantController as Assistant, AuditController as Audit, AuthController as AuthC, DashboardController as Dash, EvidenceController as Ev, GraphController as Graph, IntegrationController as Integ, InvestigationController as Inv, MediaController as Media, ModuleController as Mod, ReportController as Rep, SettingsController as Set};

$write = ['role:write'];
$admin = ['role:admin'];

return [
    ['GET', '/login', [AuthC::class, 'form'], ['guest']],
    ['POST', '/login', [AuthC::class, 'login'], ['guest']],
    ['POST', '/logout', [AuthC::class, 'logout']],
    ['GET', '/share/{id}/{exp}/{sig}', [Media::class, 'share'], []],

    ['GET', '/', [Dash::class, 'index']],
    ['GET', '/investigations', [Inv::class, 'index']],
    ['GET', '/investigations/new', [Inv::class, 'create'], $write],
    ['POST', '/investigations', [Inv::class, 'store'], $write],
    ['GET', '/investigations/{id}', [Inv::class, 'show']],
    ['POST', '/investigations/{id}/tick', [Inv::class, 'tick']],
    ['POST', '/investigations/{id}/indicators', [Inv::class, 'addIndicator'], $write],
    ['POST', '/investigations/{id}/ocr', [Inv::class, 'ocr'], $write],
    ['POST', '/investigations/{id}/retry', [Inv::class, 'retry'], $write],
    ['POST', '/investigations/{id}/analyse', [Inv::class, 'analyse'], $write],
    ['POST', '/investigations/{id}/delete', [Inv::class, 'destroy'], $write],
    ['POST', '/investigations/{id}/report', [Rep::class, 'generate'], $write],
    ['GET', '/investigations/{id}/graph.json', [Graph::class, 'data']],
    ['POST', '/findings/{id}/review', [Inv::class, 'review'], $write],
    ['POST', '/findings/{id}/evidence', [Ev::class, 'register'], $write],

    ['GET', '/search', [Mod::class, 'search'], $write],
    ['GET', '/module/{slug}', [Mod::class, 'show'], $write],
    ['GET', '/tools', [Mod::class, 'tools']],
    ['GET', '/evidence', [Ev::class, 'index']],
    ['GET', '/evidence/{id}', [Ev::class, 'show']],
    ['POST', '/evidence/{id}/notes', [Ev::class, 'notes'], $write],
    ['POST', '/evidence/{id}/verify', [Ev::class, 'verify'], $write],
    ['GET', '/graph', [Graph::class, 'index']],
    ['GET', '/assistant', [Assistant::class, 'index']],
    ['GET', '/reports', [Rep::class, 'index']],
    ['GET', '/reports/{id}', [Rep::class, 'download']],

    ['GET', '/media/file/{id}', [Media::class, 'file']],
    ['GET', '/media/thumb/{id}', [Media::class, 'thumbnail']],
    ['POST', '/media/reverse/{id}', [Media::class, 'reverse'], $write],

    ['GET', '/integrations', [Integ::class, 'index'], $admin],
    ['POST', '/integrations/{slug}', [Integ::class, 'save'], $admin],
    ['POST', '/integrations/{slug}/test', [Integ::class, 'test'], $admin],
    ['POST', '/integrations/{slug}/clear', [Integ::class, 'clear'], $admin],
    ['GET', '/settings', [Set::class, 'index']],
    ['POST', '/settings', [Set::class, 'save'], $admin],
    ['POST', '/settings/password', [Set::class, 'password']],
    ['POST', '/settings/users', [Set::class, 'createUser'], $admin],
    ['POST', '/settings/users/{id}', [Set::class, 'updateUser'], $admin],
    ['POST', '/settings/backup', [Set::class, 'backup'], $admin],
    ['GET', '/settings/backup/{name}', [Set::class, 'downloadBackup'], $admin],
    ['GET', '/audit', [Audit::class, 'index'], $admin],
    ['POST', '/audit/verify', [Audit::class, 'verify'], $admin],
];
