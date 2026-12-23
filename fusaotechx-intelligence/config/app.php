<?php
use App\Core\Config;

return [
    'name' => 'FUSÃOTECHX INTELLIGENCE',
    'slogan' => 'Investigar. Correlacionar. Compreender.',
    'owner' => 'FusãoTechX Mz',
    'version' => '1.0.0',
    'url' => rtrim((string) Config::env('APP_URL', ''), '/'),
    'key' => Config::env('APP_KEY', ''),
    'timezone' => Config::env('APP_TIMEZONE', 'Africa/Maputo'),
    'session_idle' => 60 * (int) Config::env('SESSION_IDLE_MINUTES', '60'),
    'db' => [
        'host' => Config::env('DB_HOST', 'localhost'),
        'port' => Config::env('DB_PORT', '3306'),
        'name' => Config::env('DB_NAME', ''),
        'user' => Config::env('DB_USER', ''),
        'pass' => Config::env('DB_PASS', ''),
    ],
    'upload_max' => 15 * 1024 * 1024,
    // Sem dados pessoais nem do caso: identifica apenas o software perante as fontes.
    'user_agent' => 'FusaoTechX-Intelligence/1.0 (+https://fusaotech.com)',
];
