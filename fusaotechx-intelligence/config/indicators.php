<?php
/* Tipos de indicador. 'pivot' = pode ser expandido automaticamente; dados de pessoas nunca o são. */
return [
    'name'         => ['label' => 'Nome', 'icon' => 'bi-person', 'placeholder' => 'Nome completo', 'pivot' => false],
    'email'        => ['label' => 'Email', 'icon' => 'bi-envelope', 'placeholder' => 'nome@dominio.co.mz', 'pivot' => false],
    'phone'        => ['label' => 'Telefone', 'icon' => 'bi-telephone', 'placeholder' => '+258 84 000 0000', 'pivot' => false],
    'username'     => ['label' => 'Nome de utilizador', 'icon' => 'bi-at', 'placeholder' => 'utilizador123', 'pivot' => false],
    'url'          => ['label' => 'URL', 'icon' => 'bi-link-45deg', 'placeholder' => 'https://dominio.com/pagina', 'pivot' => true],
    'domain'       => ['label' => 'Domínio', 'icon' => 'bi-globe2', 'placeholder' => 'dominio.co.mz', 'pivot' => true],
    'ip'           => ['label' => 'Endereço IP', 'icon' => 'bi-hdd-network', 'placeholder' => '8.8.8.8 ou 2001:db8::1', 'pivot' => true],
    'organization' => ['label' => 'Organização', 'icon' => 'bi-building', 'placeholder' => 'Nome da organização', 'pivot' => false],
    'hash'         => ['label' => 'Hash', 'icon' => 'bi-fingerprint', 'placeholder' => 'MD5, SHA-1 ou SHA-256', 'pivot' => false],
    'text'         => ['label' => 'Texto', 'icon' => 'bi-card-text', 'placeholder' => 'Texto de onde extrair indicadores', 'pivot' => false],
    'image'        => ['label' => 'Imagem', 'icon' => 'bi-image', 'placeholder' => '', 'pivot' => false, 'file' => true],
    'document'     => ['label' => 'Documento', 'icon' => 'bi-file-earmark-text', 'placeholder' => '', 'pivot' => false, 'file' => true],
    // Entidades que só existem no grafo
    'certificate'  => ['label' => 'Certificado', 'icon' => 'bi-patch-check', 'internal' => true],
    'asn'          => ['label' => 'Rede (ASN)', 'icon' => 'bi-diagram-3', 'internal' => true],
    'threat'       => ['label' => 'Ameaça', 'icon' => 'bi-exclamation-triangle', 'internal' => true],
    'profile'      => ['label' => 'Perfil público', 'icon' => 'bi-person-badge', 'internal' => true],
];
