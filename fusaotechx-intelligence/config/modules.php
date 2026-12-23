<?php
/* Páginas de módulo. types = tipos aceites no formulário; modules = módulos de coletores cujos resultados são listados. */
return [
    'search' => ['title' => 'OSINT Search', 'lead' => 'Pesquisa rápida por qualquer indicador. O tipo é reconhecido automaticamente.', 'types' => ['auto', 'name', 'username', 'organization', 'email', 'phone', 'domain', 'url', 'ip', 'hash', 'text'], 'modules' => ['name'], 'label' => 'Indicador'],
    'image' => ['title' => 'Image Intelligence', 'lead' => 'Metadados, hashes, duplicados, sinais de edição e texto. Não identifica pessoas pelo rosto.', 'types' => ['image'], 'modules' => ['image'], 'label' => 'Imagem'],
    'email' => ['title' => 'Email Intelligence', 'lead' => 'Validade, autenticação do domínio, perfil público e exposição em fugas de dados.', 'types' => ['email'], 'modules' => ['email'], 'label' => 'Endereço de email'],
    'phone' => ['title' => 'Phone Intelligence', 'lead' => 'Formato, país, tipo e operadora original. Não localiza pessoas.', 'types' => ['phone'], 'modules' => ['phone'], 'label' => 'Número de telefone'],
    'domain' => ['title' => 'Domain Intelligence', 'lead' => 'Registo, DNS, certificados, subdomínios, tecnologias e configuração.', 'types' => ['domain', 'url'], 'modules' => ['domain', 'url'], 'label' => 'Domínio ou URL'],
    'ip' => ['title' => 'IP Intelligence', 'lead' => 'Rede, titular, serviços expostos e reputação. A localização é sempre aproximada.', 'types' => ['ip'], 'modules' => ['ip'], 'label' => 'Endereço IP'],
    'social' => ['title' => 'Social Media Intelligence', 'lead' => 'Perfis e publicações públicas por username. Um username igual não prova a mesma identidade.', 'types' => ['username'], 'modules' => ['username', 'social'], 'label' => 'Username'],
    'threat' => ['title' => 'Threat Intelligence', 'lead' => 'Confronta URLs, domínios, IPs e hashes com bases de ameaças.', 'types' => ['auto', 'url', 'domain', 'ip', 'hash'], 'modules' => ['threat'], 'label' => 'URL, domínio, IP ou hash'],
];
