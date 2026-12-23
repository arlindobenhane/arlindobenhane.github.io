<?php
/* Páginas de módulo. types = tipos aceites no formulário; modules = módulos de coletores cujos resultados são listados. */
return [
    'search' => ['title' => 'Pesquisa OSINT', 'lead' => 'Pesquisa rápida por qualquer indicador. O tipo é reconhecido automaticamente.', 'types' => ['auto', 'name', 'username', 'organization', 'email', 'phone', 'domain', 'url', 'ip', 'hash', 'text'], 'modules' => ['name'], 'label' => 'Indicador'],
    'image' => ['title' => 'Análise de imagens', 'lead' => 'Metadados, hashes, duplicados, sinais de edição e texto. Não identifica pessoas pelo rosto.', 'types' => ['image'], 'modules' => ['image'], 'label' => 'Imagem'],
    'email' => ['title' => 'Análise de emails', 'lead' => 'Validade, autenticação do domínio, perfil público e exposição em fugas de dados.', 'types' => ['email'], 'modules' => ['email'], 'label' => 'Endereço de email'],
    'phone' => ['title' => 'Análise de telefones', 'lead' => 'Formato, país, tipo e operadora original. Não localiza pessoas.', 'types' => ['phone'], 'modules' => ['phone'], 'label' => 'Número de telefone'],
    'domain' => ['title' => 'Análise de domínios', 'lead' => 'Registo, DNS, certificados, subdomínios, tecnologias e configuração.', 'types' => ['domain', 'url'], 'modules' => ['domain', 'url'], 'label' => 'Domínio ou URL'],
    'ip' => ['title' => 'Análise de IPs', 'lead' => 'Rede, titular, serviços expostos e reputação. A localização é sempre aproximada.', 'types' => ['ip'], 'modules' => ['ip'], 'label' => 'Endereço IP'],
    'social' => ['title' => 'Análise de redes sociais', 'lead' => 'Perfis e publicações públicas por nome de utilizador. Um nome de utilizador igual não prova a mesma identidade.', 'types' => ['username'], 'modules' => ['username', 'social'], 'label' => 'Nome de utilizador'],
    'threat' => ['title' => 'Análise de ameaças', 'lead' => 'Confronta URLs, domínios, IPs e hashes com bases de ameaças.', 'types' => ['auto', 'url', 'domain', 'ip', 'hash'], 'modules' => ['threat'], 'label' => 'URL, domínio, IP ou hash'],
];
