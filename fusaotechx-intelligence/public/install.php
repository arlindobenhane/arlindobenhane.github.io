<?php
/* Entrada do instalador. Sem sintaxe recente, para poder avisar em versões antigas de PHP. */
if (PHP_VERSION_ID < 80200) {
    header('Content-Type: text/html; charset=utf-8');
    http_response_code(500);
    exit('<h1>PHP 8.2 ou superior necess&aacute;rio</h1><p>Este dom&iacute;nio usa PHP ' . htmlspecialchars(PHP_VERSION) . '. No cPanel abra MultiPHP Manager (ou Select PHP Version), escolha 8.2 ou superior e recarregue a p&aacute;gina.</p>');
}
foreach (array('mbstring', 'openssl', 'pdo_mysql', 'curl', 'dom') as $ext) {
    if (!extension_loaded($ext)) {
        header('Content-Type: text/html; charset=utf-8');
        http_response_code(500);
        exit('<h1>Extens&atilde;o PHP em falta: ' . $ext . '</h1><p>Active-a em Select PHP Version, Extensions, e recarregue a p&aacute;gina.</p>');
    }
}
require dirname(__DIR__) . '/app/bootstrap.php';
require dirname(__DIR__) . '/app/installer.php';
