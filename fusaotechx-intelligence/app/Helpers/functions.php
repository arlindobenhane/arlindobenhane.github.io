<?php
declare(strict_types=1);

use App\Core\Config;
use App\Core\Csrf;

function base_path(string $path = ''): string
{
    return dirname(__DIR__, 2) . ($path === '' ? '' : '/' . ltrim($path, '/'));
}

function storage_path(string $path = ''): string
{
    return base_path('storage' . ($path === '' ? '' : '/' . ltrim($path, '/')));
}

function config(string $key, mixed $default = null): mixed
{
    return Config::get($key, $default);
}

/** Escape HTML. Usar em toda a saída de dados. */
function e(mixed $value): string
{
    return htmlspecialchars((string) ($value ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/** Prefixo do URL onde a aplicação está instalada (suporta subpastas). */
function base_url(): string
{
    static $base = null;
    if ($base !== null) {
        return $base;
    }
    $dir = rtrim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '/')), '/.');
    $uri = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
    if (str_ends_with($dir, '/public') && !str_starts_with($uri, $dir)) {
        $dir = substr($dir, 0, -7);
    }
    return $base = $dir;
}

function url(string $path = ''): string
{
    return base_url() . '/' . ltrim($path, '/');
}

function asset(string $path): string
{
    $file = base_path('public/assets/' . $path);
    return url('assets/' . $path) . '?v=' . (is_file($file) ? filemtime($file) : '0');
}

/** Devolve o URL só se for http(s), para nunca gerar links javascript: a partir de dados externos. */
function safe_link(?string $url): ?string
{
    return $url !== null && preg_match('#^https?://#i', $url) ? $url : null;
}

function csrf_field(): string
{
    return '<input type="hidden" name="_token" value="' . e(Csrf::token()) . '">';
}

function fmt_date(?string $date, string $format = 'd/m/Y H:i'): string
{
    if (!$date) {
        return '—';
    }
    $ts = strtotime($date);
    return $ts ? date($format, $ts) : '—';
}

function fmt_bytes(int $bytes): string
{
    foreach (['B', 'KB', 'MB'] as $unit) {
        if ($bytes < 1024) {
            return round($bytes, 1) . ' ' . $unit;
        }
        $bytes = (int) round($bytes / 1024);
    }
    return $bytes . ' GB';
}

function plural(int $n, string $one, string $many): string
{
    return number_format($n, 0, ',', ' ') . ' ' . ($n === 1 ? $one : $many);
}

function excerpt(?string $text, int $length = 160): string
{
    $text = trim((string) preg_replace('/\s+/u', ' ', (string) $text));
    return mb_strlen($text) > $length ? mb_substr($text, 0, $length - 1) . '…' : $text;
}

/** Garante UTF-8 válido em dados vindos de fontes externas. */
function utf8(string $text): string
{
    if (mb_check_encoding($text, 'UTF-8')) {
        return $text;
    }
    return mb_convert_encoding($text, 'UTF-8', 'Windows-1252');
}

function to_json(mixed $value): string
{
    return json_encode($value, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR) ?: 'null';
}

function status_label(string $status): string
{
    return [
        'pending' => 'Pendente', 'processing' => 'Em execução', 'completed' => 'Concluída',
        'partial' => 'Parcialmente concluída', 'failed' => 'Falhou', 'review' => 'Requer revisão',
    ][$status] ?? $status;
}

/** Texto apresentado para o código de resultado guardado em tasks.outcome. */
function outcome_label(string $outcome): string
{
    return [
        'OK' => 'RESPONDEU', 'NO RESULTS FOUND' => 'SEM RESULTADOS', 'SOURCE UNAVAILABLE' => 'FONTE INDISPONÍVEL',
        'API NOT CONFIGURED' => 'API NÃO CONFIGURADA', 'LIMIT REACHED' => 'LIMITE ATINGIDO', 'MANUAL CHECK' => 'VERIFICAÇÃO MANUAL',
    ][$outcome] ?? $outcome;
}

function assertion_label(string $assertion): string
{
    return [
        'fact' => 'Facto confirmado', 'indication' => 'Indício',
        'hypothesis' => 'Hipótese', 'unverified' => 'Não verificado',
    ][$assertion] ?? $assertion;
}

function severity_label(string $severity): string
{
    return ['none' => 'Informativo', 'low' => 'Baixa', 'medium' => 'Média', 'high' => 'Alta'][$severity] ?? $severity;
}

function type_label(string $type): string
{
    return config('indicators.' . $type . '.label', ucfirst($type));
}

function category_label(string $category): string
{
    return [
        'alerta' => 'Alerta', 'ameaca' => 'Ameaça', 'autoria' => 'Autoria de código', 'configuracao' => 'Configuração', 'contactos' => 'Contactos', 'contas' => 'Contas', 'contexto' => 'Contexto', 'correspondencia' => 'Correspondência', 'dns' => 'DNS', 'documentos' => 'Documentos', 'exposicao' => 'Exposição', 'extracao' => 'Extração',
        'geolocalizacao' => 'Localização aproximada', 'historico' => 'Histórico', 'manipulacao' => 'Manipulação', 'manual' => 'Verificação manual', 'noticia' => 'Notícia', 'ocr' => 'Texto em imagem (OCR)',
        'pagina' => 'Página', 'presenca' => 'Presença em sites', 'publicacao' => 'Publicação', 'reputacao' => 'Reputação', 'reversa' => 'Pesquisa reversa', 'semelhantes' => 'Domínios parecidos', 'servicos' => 'Serviços', 'subdominios' => 'Subdomínios', 'tecnico' => 'Dados técnicos', 'validacao' => 'Validação', 'visual' => 'Análise visual',
    ][$category] ?? ucfirst($category);
}

function type_icon(string $type): string
{
    return config('indicators.' . $type . '.icon', 'bi-tag');
}

function audit_label(string $action): string
{
    return [
        'login.success' => 'Início de sessão', 'login.failed' => 'Tentativa de acesso falhada', 'login.blocked' => 'Acesso bloqueado por excesso de tentativas', 'logout' => 'Fim de sessão',
        'investigation.created' => 'Investigação criada', 'investigation.finished' => 'Investigação terminada', 'investigation.retry' => 'Consultas repetidas', 'investigation.deleted' => 'Investigação eliminada', 'investigation.expired' => 'Investigação expirada',
        'indicator.added' => 'Indicador acrescentado', 'image.ocr' => 'OCR executado', 'image.shared' => 'Imagem partilhada com motor externo',
        'finding.relevant' => 'Resultado destacado', 'finding.discarded' => 'Resultado descartado', 'finding.open' => 'Resultado reposto', 'finding.acknowledge' => 'Alerta confirmado',
        'evidence.registered' => 'Evidência registada', 'evidence.notes' => 'Observações de evidência', 'evidence.verified' => 'Integridade confirmada', 'evidence.INTEGRITY_FAILED' => 'Integridade falhou',
        'report.generated' => 'Relatório gerado', 'report.downloaded' => 'Relatório descarregado', 'integration.saved' => 'Integração configurada', 'integration.tested' => 'Integração testada', 'integration.cleared' => 'Credenciais removidas',
        'settings.saved' => 'Definições alteradas', 'user.created' => 'Conta criada', 'user.updated' => 'Conta alterada', 'user.password_changed' => 'Palavra-passe alterada', 'backup.created' => 'Cópia de segurança criada', 'backup.downloaded' => 'Cópia de segurança descarregada', 'install.completed' => 'Instalação concluída',
    ][$action] ?? $action;
}
